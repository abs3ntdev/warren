//! Adaptive blocked-answer TTL (`blocking.adaptive_ttl`): a (client, name) pair that keeps
//! getting blocked (an app retrying a blocked host in a loop) gets a longer NXDOMAIN TTL so the
//! client's own cache absorbs the retries.
//!
//! Counting is entirely off the query path: the query-log drain thread (`plugins::bg`) feeds
//! every blocked record to [`observe`], which keeps per-pair hourly counts in a bounded map and
//! republishes the set of pairs over the threshold ("storms") through an `ArcSwap`. The DNS path
//! reads that set only in `Resolver::blocked_ttl_slow`, which runs only when some blocked-TTL
//! option is configured (otherwise the blocked path reads one precomputed field). Counting needs
//! the log drain, i.e. at least one `query-log` plugin; without one the set stays empty.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;

use warren_config::AdaptiveTtl;

const WINDOW_MS: u64 = 3_600_000;

type Pair = (IpAddr, Box<str>);

struct Counter {
    cfg: Option<AdaptiveTtl>,
    /// pair -> (window start ms, count)
    counts: HashMap<Pair, (u64, u32)>,
}

/// One per resolver; the drain-thread tagger holds a clone (`Arc`).
pub struct Adaptive {
    counter: Mutex<Counter>,
    storms: ArcSwap<HashSet<Pair>>,
    /// Blocked answers sent with the longer TTL.
    pub extended_total: AtomicU64,
}

impl Default for Adaptive {
    fn default() -> Self {
        Self {
            counter: Mutex::new(Counter {
                cfg: None,
                counts: HashMap::new(),
            }),
            storms: Default::default(),
            extended_total: AtomicU64::new(0),
        }
    }
}

impl Adaptive {
    /// Apply config (start / reload). `None` or disabled clears all state.
    pub fn configure(&self, cfg: Option<&AdaptiveTtl>) {
        let mut c = self.counter.lock().unwrap();
        let cfg = cfg.filter(|a| a.enabled).cloned();
        if cfg.is_none() {
            c.counts.clear();
            self.storms.store(Default::default());
        }
        c.cfg = cfg;
    }

    pub fn enabled(&self) -> bool {
        self.counter.lock().unwrap().cfg.is_some()
    }

    /// Drain thread: one blocked answer for `(client, name)` at `now_ms`.
    pub fn observe(&self, client: IpAddr, name: &str, now_ms: u64) {
        let mut g = self.counter.lock().unwrap();
        let c = &mut *g;
        let Some(cfg) = c.cfg.clone() else { return };
        let cap = cfg.max_entries.max(64);
        let thr = cfg.threshold_per_hour.max(1);
        let key: Pair = (client, name.to_ascii_lowercase().into());
        let e = c.counts.entry(key.clone()).or_insert((now_ms, 0));
        if now_ms.saturating_sub(e.0) >= WINDOW_MS {
            *e = (now_ms, 0);
        }
        e.1 = e.1.saturating_add(1);
        let hot = e.1 > thr;
        if c.counts.len() > cap {
            c.counts
                .retain(|_, (t, _)| now_ms.saturating_sub(*t) < WINDOW_MS);
            if c.counts.len() > cap {
                let mut v: Vec<_> = c.counts.drain().collect();
                v.sort_by_key(|(_, (_, n))| std::cmp::Reverse(*n));
                v.truncate(cap / 2);
                c.counts.extend(v);
            }
        }
        let storms = self.storms.load();
        let stale = storms.iter().any(|p| {
            c.counts
                .get(p)
                .is_none_or(|(t, _)| now_ms.saturating_sub(*t) >= WINDOW_MS)
        });
        if hot != storms.contains(&key) || stale {
            let next: HashSet<Pair> = c
                .counts
                .iter()
                .filter(|(_, (t, n))| *n > thr && now_ms.saturating_sub(*t) < WINDOW_MS)
                .map(|(k, _)| k.clone())
                .collect();
            self.storms.store(Arc::new(next));
        }
    }

    /// DNS path (slow branch only): `base`, or `adaptive_ttl` when the pair is a storm.
    pub fn ttl(&self, client: IpAddr, name: &str, base: u32, adaptive_ttl: u32) -> u32 {
        let s = self.storms.load();
        if s.is_empty() || adaptive_ttl <= base {
            return base;
        }
        if s.contains(&(client, name.to_ascii_lowercase().into())) {
            self.extended_total.fetch_add(1, Ordering::Relaxed);
            adaptive_ttl
        } else {
            base
        }
    }

    /// Pairs currently over the threshold.
    pub fn hot_pairs(&self) -> usize {
        self.storms.load().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storms_after_threshold_per_pair_and_expire() {
        let c1: IpAddr = "192.168.0.5".parse().unwrap();
        let c2: IpAddr = "192.168.0.6".parse().unwrap();
        let a = Adaptive::default();
        a.configure(Some(&AdaptiveTtl {
            enabled: true,
            threshold_per_hour: 3,
            ttl: 3600,
            max_entries: 64,
        }));
        for _ in 0..3 {
            a.observe(c1, "x.sentry.io", 1000);
        }
        assert_eq!(a.ttl(c1, "x.sentry.io", 30, 3600), 30);
        a.observe(c1, "X.Sentry.IO", 1001);
        assert_eq!(a.ttl(c1, "x.sentry.io", 30, 3600), 3600);
        assert_eq!(a.ttl(c2, "x.sentry.io", 30, 3600), 30, "other client");
        assert_eq!(a.ttl(c1, "slackb.com", 30, 3600), 30, "other name");
        assert_eq!(a.ttl(c1, "x.sentry.io", 7200, 3600), 7200, "never lowers");
        a.observe(c2, "y.test", 1000 + WINDOW_MS);
        assert_eq!(a.ttl(c1, "x.sentry.io", 30, 3600), 30, "window expired");
        for i in 0..1000 {
            a.observe(c2, &format!("n{i}.test"), 2 * WINDOW_MS);
        }
        assert!(a.counter.lock().unwrap().counts.len() <= 64);
        a.configure(None);
        assert_eq!(a.hot_pairs(), 0);
    }
}
