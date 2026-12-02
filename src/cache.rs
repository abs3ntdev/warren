//! Response cache with serve-stale (RFC 8767), prefetch signalling and disk persistence.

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

#[derive(Clone)]
struct Entry {
    /// Pre-decoded response (hits clone this instead of re-parsing wire bytes).
    message: Arc<Message>,
    stored_at: u64,
    ttl: u32,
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
    pub message: Message,
    pub freshness: Freshness,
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
        if !self.cfg.enabled
            || !matches!(
                m.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
            || m.metadata.truncation
        {
            return;
        }
        self.inner.insert(
            key,
            Entry {
                message: Arc::new(m.clone()),
                stored_at: now(),
                ttl: self.ttl_of(m),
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
        let mut m = Message::clone(&e.message);
        for r in m
            .answers
            .iter_mut()
            .chain(m.authorities.iter_mut())
            .chain(m.additionals.iter_mut())
        {
            r.ttl = r.ttl.min(remaining);
        }
        if freshness == Freshness::Stale {
            self.stale_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        Some(CacheHit {
            message: m,
            freshness,
        })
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
            let Ok(bytes) = e.message.to_vec() else {
                continue;
            };
            buf.extend_from_slice(&(k.len() as u16).to_be_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(&e.stored_at.to_be_bytes());
            buf.extend_from_slice(&e.ttl.to_be_bytes());
            buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            buf.extend_from_slice(&bytes);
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
                let Ok(message) = Message::from_vec(bytes) else {
                    continue;
                };
                self.inner.insert(
                    k,
                    Entry {
                        message: Arc::new(message),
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
        assert!(c.get("a|A").unwrap().message.answers[0].ttl > 100);
        assert!(c.get("a|A|do").unwrap().message.answers[0].ttl <= 100);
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
        let mut h = c.get_at("k", t + 100).unwrap();
        assert_eq!(h.message.answers[0].ttl, 30);
        h.message.metadata.id = 999;
        let f = c.get_at("k", t).unwrap();
        assert_eq!(f.message.answers[0].ttl, 60);
        assert_eq!(f.message.metadata.id, 1);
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
        assert!(p.message.answers[0].ttl <= 5);
        let s = c.get_at("k", t + 100).unwrap();
        assert_eq!(s.freshness, Freshness::Stale);
        assert_eq!(s.message.answers[0].ttl, 30);
        assert!(c.get_at("k", t + 200).is_none());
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
