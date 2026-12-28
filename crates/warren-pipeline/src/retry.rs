//! Volatile retry policy. Only the singleflight leader records the final resolution
//! outcome. No DNS packets, error strings or wall-clock deadlines are retained.
use super::*;
use std::hash::{BuildHasher, RandomState};
use tokio::time::Instant;

const WINDOW: Duration = Duration::from_secs(30);
const THRESHOLD: usize = 3;

#[derive(Default)]
pub(super) struct Counters {
    pub suppressed: AtomicU64,
    pub refresh_deferred: AtomicU64,
    pub fallback_deferred: AtomicU64,
}

impl Resolver {
    pub(super) fn retry_error(&self, rt: &Runtime, opts: &FetchOpts) -> Option<FetchError> {
        if self.inner.sandbox {
            return None;
        }
        let reason = rt.failures.active(&opts.flight)?;
        // Refusals and protocol errors can defer background work but are
        // not transient failures to serve to clients.
        if matches!(reason, FailureReason::Protocol | FailureReason::Refused) {
            return None;
        }
        self.inner
            .retry_counts
            .suppressed
            .fetch_add(1, Ordering::Relaxed);
        Some((reason, Arc::from("transient failure backoff")))
    }

    /// Cumulative per-resolver counts and the current generation's outage state.
    pub fn retry_diagnostics(&self) -> serde_json::Value {
        let rt = self.rt();
        let c = &self.inner.retry_counts;
        serde_json::json!({
            "suppressed": c.suppressed.load(Ordering::Relaxed),
            "refresh_deferred": c.refresh_deferred.load(Ordering::Relaxed),
            "fallback_deferred": c.fallback_deferred.load(Ordering::Relaxed),
            "outage": rt.tier.outage() || rt.pools.values().any(|p| p.tier.outage()),
        })
    }
}

// CacheKeyParts already includes DO, CD, stub, pool and derived ECS. Include the
// route separately, even for conditional forwarders, and scope fixed ECS by generation.
pub(super) fn identity(
    rt: &Runtime,
    key: &str,
    route: &str,
    q: &Query,
    req: Option<&Message>,
) -> Arc<str> {
    let rd = req.is_none_or(|m| m.metadata.recursion_desired);
    let ad = req.is_some_and(|m| m.metadata.authentic_data);
    format!(
        "g{}:{}:{}:{rd}:{ad}:{}:{route}{key}",
        rt.generation,
        u16::from(q.query_type),
        u16::from(q.query_class),
        route.len()
    )
    .into()
}

#[derive(Clone, Copy)]
struct Backoff {
    until: Instant,
    delay: Duration,
}

impl Backoff {
    fn next(now: Instant, previous: Option<Self>) -> Self {
        // Keep history briefly beyond expiry for the next *actual* attempt.
        // A lookup never extends the deadline, and idle keys restart at 1s.
        let delay = previous
            .filter(|p| now < p.until + WINDOW)
            .map_or(Duration::from_secs(1), |p| {
                (p.delay * 2).min(Duration::from_secs(10))
            });
        Self {
            until: now + delay,
            delay,
        }
    }
}

struct Failure {
    key: Arc<str>,
    reason: FailureReason,
    retry: Backoff,
}

// 256 buckets of at most 16 entries. Both lookup and reclamation have bounded
// work even under random-name floods. Hash collisions never establish identity.
pub(super) struct Failures {
    hash: RandomState,
    buckets: Box<[Mutex<Vec<Failure>>]>,
}

impl Default for Failures {
    fn default() -> Self {
        Self {
            hash: RandomState::new(),
            buckets: (0..256).map(|_| Mutex::default()).collect(),
        }
    }
}

impl Failures {
    fn bucket(&self, key: &str) -> std::sync::MutexGuard<'_, Vec<Failure>> {
        self.buckets[self.hash.hash_one(key) as usize % self.buckets.len()]
            .lock()
            .unwrap()
    }

    pub fn active(&self, key: &str) -> Option<FailureReason> {
        self.bucket(key)
            .iter()
            .find(|f| &*f.key == key && Instant::now() < f.retry.until)
            .map(|f| f.reason)
    }

    pub fn record(&self, key: &Arc<str>, reason: Option<FailureReason>) {
        let mut entries = self.bucket(key);
        let old = entries
            .iter()
            .position(|f| f.key == *key)
            .map(|i| entries.swap_remove(i).retry);
        if let Some(reason) = reason {
            if entries.len() == 16 {
                let (i, _) = entries
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, f)| f.retry.until)
                    .unwrap();
                entries.swap_remove(i);
            }
            entries.push(Failure {
                key: key.clone(),
                reason,
                retry: Backoff::next(Instant::now(), old),
            });
        }
    }
}

fn failure(result: &FetchResult) -> Option<FailureReason> {
    match result {
        Err((reason, _)) => Some(*reason),
        Ok((m, label)) if m.metadata.response_code == ResponseCode::ServFail => {
            Some(if label == "recursive" {
                FailureReason::Recursive
            } else {
                FailureReason::Returned
            })
        }
        _ => None,
    }
}

// A DNS reply (even SERVFAIL, REFUSED or FORMERR) proves reachability.
// Only missing replies can trip a breaker shared by unrelated names.
fn connectivity_failure(result: &FetchResult) -> bool {
    matches!(result, Err((reason, _)) if !matches!(reason, FailureReason::Protocol | FailureReason::Refused))
}

impl FetchOpts {
    pub(super) fn record(&self, rt: &Runtime, q: &Query, result: &FetchResult) {
        let reason = failure(result);
        rt.failures.record(&self.flight, reason);
        if let Some(tier) = &self.tier {
            if reason.is_none() {
                tier.domains.lock().unwrap().clear();
            } else if connectivity_failure(result) {
                tier.failed(&q.name);
            }
        }
    }
}

/// One per configured public tier (default or named pool), never per queried name.
#[derive(Default)]
pub(super) struct Tier {
    domains: Mutex<Vec<(String, Instant)>>,
    fallback: Mutex<Breaker>,
    probe: tokio::sync::Mutex<()>,
}

impl Tier {
    fn failed(&self, name: &Name) {
        // An extra label distinguishes a registrable apex from the helper's
        // unknown-suffix passthrough. Group private siblings by the last two labels.
        let probe = format!("_.{}", name.to_ascii().trim_end_matches('.')).to_ascii_lowercase();
        let mut domain = warren_blocking::impact::registrable(&probe);
        if domain == probe {
            domain = name
                .trim_to(2)
                .to_ascii()
                .trim_end_matches('.')
                .to_ascii_lowercase();
        }
        let now = Instant::now();
        let mut recent = self.domains.lock().unwrap();
        recent.retain(|(d, until)| d != &domain && now < *until);
        if recent.len() == THRESHOLD {
            recent.remove(0);
        }
        recent.push((domain, now + WINDOW));
    }

    pub fn outage(&self) -> bool {
        let recent = self.domains.lock().unwrap();
        recent.len() == THRESHOLD && Instant::now() < recent[0].1
    }

    // The async mutex is never waited on: its guard leases the only half-open
    // probe and releases it even if the upstream future is cancelled.
    pub fn admit(&self) -> Option<Attempt<'_>> {
        let breaker = self.fallback.lock().unwrap();
        let probe = if let Some(backoff) = breaker.open {
            if Instant::now() < backoff.until {
                return None;
            }
            Some(self.probe.try_lock().ok()?)
        } else {
            None
        };
        Some(Attempt { tier: self, probe })
    }
}

#[derive(Default)]
struct Breaker {
    failures: usize,
    last: Option<Instant>,
    open: Option<Backoff>,
}

pub(super) struct Attempt<'a> {
    tier: &'a Tier,
    probe: Option<tokio::sync::MutexGuard<'a, ()>>,
}

impl Attempt<'_> {
    pub fn finish(self, result: &FetchResult) {
        let mut b = self.tier.fallback.lock().unwrap();
        if !connectivity_failure(result) {
            *b = Breaker::default();
        } else if b.open.is_none() || self.probe.is_some() {
            let now = Instant::now();
            if b.last.is_some_and(|t| now >= t + WINDOW) {
                *b = Breaker::default();
            }
            b.last = Some(now);
            b.failures += 1;
            if b.failures >= THRESHOLD {
                b.open = Some(Backoff::next(now, b.open));
            }
        }
    }
}
