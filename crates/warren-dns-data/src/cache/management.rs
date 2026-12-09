//! Cold management operations. Kept separate so inspection adds no lookup state or work.
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Serialize;

use super::{Cache, Entry, now};
use hickory_proto::op::ResponseCode;

#[derive(Debug, Serialize, JsonSchema)]
pub struct CacheRow {
    pub domain: String,
    pub record_type: String,
    /// Cache key suffix: record type, optional DNS class and DNSSEC flag.
    pub variant: String,
    /// positive, nxdomain or nodata.
    pub status: String,
    /// At most 32 answer records, each preview limited to 512 characters.
    pub answers: Vec<String>,
    pub answers_truncated: bool,
    pub remaining_ttl: u64,
    /// TTL has expired, but the entry has not yet been removed.
    pub stale: bool,
    pub stale_servable: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CachePage {
    pub scope: String,
    pub enabled: bool,
    /// Counts of all retained entries, independent of filters and pagination.
    pub total: usize,
    pub negative: usize,
    pub stale: usize,
    /// Total entries matching the filters, including earlier pages.
    pub matched: usize,
    pub entries: Vec<CacheRow>,
    pub next_cursor: Option<String>,
}

impl Cache {
    /// Bounded-memory keyset page. Iteration never calls get() or changes cache statistics.
    /// Cache writes may race this live view. Only the page (plus one sentinel) is retained.
    pub fn inspect(
        &self,
        search: &str,
        record_type: Option<&str>,
        after: Option<&str>,
        limit: usize,
    ) -> CachePage {
        let limit = limit.clamp(1, 200);
        let t = now();
        let mut page = CachePage {
            scope: "node".into(),
            enabled: self.cfg.enabled,
            total: 0,
            negative: 0,
            stale: 0,
            matched: 0,
            entries: Vec::new(),
            next_cursor: None,
        };
        let mut selected: BTreeMap<String, Entry> = BTreeMap::new();
        for (key, entry) in self.inner.iter() {
            page.total += 1;
            page.negative += usize::from(
                entry.message.metadata.response_code == ResponseCode::NXDomain
                    || entry.message.answers.is_empty(),
            );
            page.stale += usize::from(t.saturating_sub(entry.stored_at) >= u64::from(entry.ttl));
            let Some((domain, variant)) = key.split_once('|') else {
                continue;
            };
            let qtype = variant.split('|').next().unwrap_or(variant);
            if !domain.contains(search) || record_type.is_some_and(|wanted| qtype != wanted) {
                continue;
            }
            page.matched += 1;
            if after.is_some_and(|cursor| key.as_str() <= cursor) {
                continue;
            }
            if selected.len() < limit + 1
                || selected
                    .last_key_value()
                    .is_some_and(|(last, _)| key < *last)
            {
                selected.insert(key, entry);
                if selected.len() > limit + 1 {
                    selected.pop_last();
                }
            }
        }
        if selected.len() > limit {
            selected.pop_last();
            page.next_cursor = selected.last_key_value().map(|(key, _)| key.clone());
        }
        page.entries = selected
            .into_iter()
            .map(|(key, entry)| {
                let (domain, variant) = key.split_once('|').unwrap();
                let age = t.saturating_sub(entry.stored_at);
                let stale = age >= u64::from(entry.ttl);
                let mut truncated = entry.message.answers.len() > 32;
                let answers = entry
                    .message
                    .answers
                    .iter()
                    .take(32)
                    .map(|r| {
                        let text = format!("{} {} {}", r.name, r.record_type(), r.data);
                        let preview: String = text.chars().take(512).collect();
                        truncated |= preview.len() != text.len();
                        preview
                    })
                    .collect();
                CacheRow {
                    domain: domain.into(),
                    record_type: variant.split('|').next().unwrap_or(variant).into(),
                    variant: variant.into(),
                    status: if entry.message.metadata.response_code == ResponseCode::NXDomain {
                        "nxdomain"
                    } else if entry.message.answers.is_empty() {
                        "nodata"
                    } else {
                        "positive"
                    }
                    .into(),
                    answers,
                    answers_truncated: truncated,
                    remaining_ttl: u64::from(entry.ttl).saturating_sub(age),
                    stale,
                    stale_servable: stale && age < u64::from(entry.ttl) + self.cfg.serve_stale_secs,
                }
            })
            .collect();
        page
    }

    /// Remove exactly this normalized owner name, regardless of type/class/DO/group suffix.
    /// Subdomains, aliases and other hosts are untouched. Concurrent upstream work can refill it.
    pub fn purge_domain(&self, domain: &str) -> usize {
        let keys: Vec<_> = self
            .inner
            .iter()
            .filter_map(|(key, _)| {
                key.split_once('|')
                    .is_some_and(|(name, _)| name == domain)
                    .then_some(key)
            })
            .collect();
        keys.into_iter()
            .filter(|key| self.inner.remove(key).is_some())
            .count()
    }
}
