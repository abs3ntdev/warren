//! Predictive prefetch: learns per-name hour-of-week popularity in bounded memory and
//! refreshes names shortly before they are expected to be queried (or before expiry when
//! they are likely re-queried in the next window), rate limited.
//!
//! Cost on the query path: one `record` call per cache-eligible query (lock-free push into a
//! bounded queue, dropping on full; only when `cache.predictive.enabled`). Drained off the query
//! path by the background `predict_loop`. Cache hits are not changed.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crossbeam_queue::ArrayQueue;

/// Bounded lock-free queue between query threads and the background predictor drain.
const QUEUE_CAP: usize = 8192;

/// Prefetches issued by the predictor (process-wide, for `/metrics`).
pub static PREFETCHED: AtomicU64 = AtomicU64::new(0);
/// Cache hits served from entries inserted by a predictive prefetch.
pub static HITS: AtomicU64 = AtomicU64::new(0);

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn prefetched_total() -> u64 {
    PREFETCHED.load(Ordering::Relaxed)
}
pub fn hits_total() -> u64 {
    HITS.load(Ordering::Relaxed)
}

/// Hours in a week (slot index = hour-of-week, UTC).
pub const SLOTS: usize = 168;

/// Hour-of-week slot for a unix timestamp. 1970-01-01 was a Thursday; slot 0 = Monday 00:00 UTC.
pub fn slot_of(unix: u64) -> usize {
    (((unix / 3600) + 3 * 24) % SLOTS as u64) as usize
}

/// Per-name state. Counts are u16 (saturating) to keep ~350 B per name.
#[derive(Clone)]
pub struct Entry<C> {
    /// Query counts per hour-of-week slot.
    pub hours: Box<[u16; SLOTS]>,
    pub total: u64,
    /// Fetch context (query, route...) supplied by the caller.
    pub ctx: C,
    pub last_seen: u64,
}

pub struct Predictor<C> {
    max_names: AtomicUsize,
    queue: ArrayQueue<(String, C, u64)>,
    inner: Mutex<HashMap<String, Entry<C>>>,
}

impl<C: Clone> Predictor<C> {
    pub fn new(max_names: usize) -> Self {
        Self {
            max_names: AtomicUsize::new(max_names.max(1)),
            queue: ArrayQueue::new(QUEUE_CAP),
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_max_names(&self, n: usize) {
        self.max_names.store(n.max(1), Ordering::Relaxed);
    }

    pub fn len(&self) -> usize {
        self.drain();
        self.inner.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Enqueue one query observation for `key` at time `t` without blocking or locking.
    /// Drops the sample if the bounded queue is full.
    pub fn record(&self, key: &str, ctx: impl FnOnce() -> C, t: u64) {
        if self.queue.is_full() {
            return;
        }
        let _ = self.queue.push((key.to_string(), ctx(), t));
    }

    /// Drain queued observations into the map and prune if over budget. Called by the
    /// background `predict_loop` and before reading candidates/stats.
    pub fn drain(&self) {
        if self.queue.is_empty() {
            return;
        }
        let mut m = self.inner.lock().unwrap();
        let max = self.max_names.load(Ordering::Relaxed);
        for _ in 0..QUEUE_CAP {
            let Some((key, ctx, t)) = self.queue.pop() else {
                break;
            };
            let s = slot_of(t);
            if let Some(e) = m.get_mut(&key) {
                e.hours[s] = e.hours[s].saturating_add(1);
                e.total += 1;
                e.last_seen = t;
                e.ctx = ctx;
                continue;
            }
            if m.len() >= max * 2 {
                Self::prune(&mut m, max);
            }
            let mut hours = Box::new([0u16; SLOTS]);
            hours[s] = 1;
            m.insert(
                key,
                Entry {
                    hours,
                    total: 1,
                    ctx,
                    last_seen: t,
                },
            );
        }
    }

    /// Keep the `keep` most queried names; halve survivors so old habits decay.
    fn prune(m: &mut HashMap<String, Entry<C>>, keep: usize) {
        let mut v: Vec<(String, Entry<C>)> = m.drain().collect();
        v.sort_by(|a, b| b.1.total.cmp(&a.1.total).then_with(|| a.0.cmp(&b.0)));
        v.truncate(keep);
        for (k, mut e) in v {
            for h in e.hours.iter_mut() {
                *h = h.div_ceil(2);
            }
            e.total = e.total.div_ceil(2);
            m.insert(k, e);
        }
    }

    /// Names expected in the slot after `t` (next hour) that are not hot in the current
    /// slot, plus names busy in the current slot: candidates to keep warm. Sorted by expected
    /// demand, highest first. `min_count`: minimum historical count in the target slot.
    pub fn candidates(&self, t: u64, min_count: u16, limit: usize) -> Vec<(String, C, u16)> {
        self.drain();
        let (cur, next) = (slot_of(t), slot_of(t + 3600));
        let m = self.inner.lock().unwrap();
        let mut v: Vec<(String, C, u16)> = m
            .iter()
            .filter_map(|(k, e)| {
                let demand = e.hours[cur].max(e.hours[next]);
                (demand >= min_count).then(|| (k.clone(), e.ctx.clone(), demand))
            })
            .collect();
        v.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        v.truncate(limit);
        v
    }

    #[cfg(test)]
    pub fn get(&self, key: &str) -> Option<Entry<C>> {
        self.drain();
        self.inner.lock().unwrap().get(key).cloned()
    }
}

/// Token bucket for prefetch rate limiting (`max_qps`).
pub struct RateLimit {
    qps: f64,
    state: Mutex<(f64, std::time::Instant)>,
}

impl RateLimit {
    pub fn new(qps: u32) -> Self {
        let qps = qps.max(1) as f64;
        Self {
            qps,
            state: Mutex::new((qps, std::time::Instant::now())),
        }
    }

    pub fn try_take(&self) -> bool {
        let mut s = self.state.lock().unwrap();
        let now = std::time::Instant::now();
        s.0 = (s.0 + now.duration_since(s.1).as_secs_f64() * self.qps).min(self.qps);
        s.1 = now;
        if s.0 >= 1.0 {
            s.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_monday_midnight() {
        // 2024-01-01 00:00 UTC was a Monday.
        assert_eq!(slot_of(1_704_067_200), 0);
        assert_eq!(slot_of(1_704_067_200 + 3600 * 25), 25);
        assert_eq!(slot_of(1_704_067_200 + 3600 * 168), 0);
    }

    #[test]
    fn bounded_and_ranked() {
        let p = Predictor::<u64>::new(3);
        let t = 1_704_067_200;
        for i in 0..10 {
            for _ in 0..=i {
                p.record(&format!("n{i}"), || i as u64, t);
            }
        }
        assert!(p.len() <= 6, "bounded to 2x max_names, got {}", p.len());
        assert!(p.get("n9").is_some() && p.get("n0").is_none());
        let c = p.candidates(t, 1, 2);
        assert_eq!(
            c.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
            vec!["n9", "n8"]
        );
    }

    #[test]
    fn predicts_next_hour() {
        let p = Predictor::<u64>::new(100);
        let mon9 = 1_704_067_200 + 9 * 3600;
        // Queried at 09:00 Monday on past weeks.
        for w in 0..4u64 {
            for _ in 0..3 {
                p.record("work.example|A", || 1, mon9 - w * 168 * 3600);
            }
        }
        p.record("rare.example|A", || 1, mon9 - 3600 * 3);
        // At 08:xx the next slot (09:00) is predicted.
        let c = p.candidates(mon9 - 1800, 2, 10);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].0, "work.example|A");
        assert_eq!(c[0].2, 12);
        // At 13:00 nothing is expected.
        assert!(p.candidates(mon9 + 4 * 3600, 2, 10).is_empty());
    }

    #[test]
    fn rate_limit() {
        let r = RateLimit::new(5);
        let n = (0..20).filter(|_| r.try_take()).count();
        assert_eq!(n, 5);
    }

    #[test]
    fn record_is_nonblocking_and_updates_ctx_on_drain() {
        let p = Predictor::<&'static str>::new(10);
        let t = 1_704_067_200;
        // Holding inner mutex must not block record() on the hot path.
        {
            let _guard = p.inner.lock().unwrap();
            p.record("app.example|A", || "route-old", t);
            p.record("app.example|A", || "route-new", t + 1);
            assert!(p.inner.try_lock().is_err());
        }
        p.drain();
        let e = p.get("app.example|A").unwrap();
        assert_eq!(e.total, 2);
        assert_eq!(e.ctx, "route-new");
    }
}
