//! Cache generation counters and bounded, privacy-filtered stale heavy hitters.
use super::*;
use serde_json::json;

const AGE: [u64; 6] = [1, 10, 60, 300, 3600, 86400];

#[derive(Default)]
pub(super) struct Counters {
    ages: [AtomicU64; AGE.len() + 1],
    sum: AtomicU64,
    ok: AtomicU64,
    failed: AtomicU64,
    pub(super) issued: AtomicU64,
}

impl Counters {
    pub(super) fn refresh(&self, result: &Flight, joined: bool) {
        if !joined {
            let cached = result
                .as_ref()
                .is_ok_and(|f| matches!(f.body, FetchedBody::Cached(_)));
            let counter = if cached { &self.ok } else { &self.failed };
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Runtime {
    pub(super) fn may_learn(&self, client: IpAddr, name: &str) -> bool {
        !self.tagger.is_system(client, name) && !self.privacy.should_skip(client, name)
    }

    pub(super) fn served_stale(&self, age: u64, client: IpAddr, name: &str) {
        self.counters.ages[AGE.partition_point(|&limit| limit < age)]
            .fetch_add(1, Ordering::Relaxed);
        self.counters.sum.fetch_add(age, Ordering::Relaxed);
        if !self.cfg.querylog.enabled
            || self.cfg.querylog.anonymize_client_ip
            || !self.may_learn(client, name)
        {
            return;
        }
        // Misra-Gries: drop a sample under contention; counts are lower bounds.
        let Ok(mut names) = self.stale_names.try_lock() else {
            return;
        };
        if let Some(n) = names.get_mut(name) {
            *n += 1;
        } else if names.len() < 128 {
            names.insert(name.to_owned(), 1);
        } else {
            names.retain(|_, n| {
                *n -= 1;
                *n != 0
            });
        }
    }
}

impl Resolver {
    /// Stale ages measure seconds past expiry on served answers (not blocked hits).
    /// Names are approximate and reset on reload, even when the cache stays warm.
    pub fn cache_diagnostics(&self) -> serde_json::Value {
        let rt = self.rt();
        let stats = rt.cache.stats();
        let c = &rt.counters;
        let mut stale = 0;
        let ages: Vec<_> = c
            .ages
            .iter()
            .enumerate()
            .map(|(i, count)| {
                stale += count.load(Ordering::Relaxed);
                json!({"le_secs": AGE.get(i), "count": stale})
            })
            .collect();
        let mut names: Vec<_> = rt
            .stale_names
            .lock()
            .unwrap()
            .iter()
            .map(|(name, &count)| (std::cmp::Reverse(count), name.clone()))
            .collect();
        names.sort_unstable();
        let top: Vec<_> = names
            .into_iter()
            .take(10)
            .map(|(count, name)| json!({"name":name, "count": count.0}))
            .collect();
        let (hits, unused) = rt.cache.predictions.totals();
        json!({
            "fresh": stats.hits, "stale": stale, "misses": stats.misses,
            "stale_age": ages, "stale_age_sum_secs": c.sum.load(Ordering::Relaxed),
            "refresh_ok": c.ok.load(Ordering::Relaxed), "refresh_failed": c.failed.load(Ordering::Relaxed),
            "predictive_prefetch": c.issued.load(Ordering::Relaxed), "predictive_hits": hits,
            "predictive_unused": unused, "top_stale": top,
        })
    }
}
