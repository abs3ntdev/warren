//! Process-lifetime counters. Only the snapshot builds JSON; no names, clients or
//! error text from requests are used as dimensions.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Default, Serialize)]
struct Failures {
    returned: AtomicU64,
    recursive: AtomicU64,
    timeout: AtomicU64,
    transport: AtomicU64,
    refused: AtomicU64,
    protocol: AtomicU64,
    unavailable: AtomicU64,
}

static FAILURES: LazyLock<Failures> = LazyLock::new(Failures::default);

/// One reason per upstream-stage SERVFAIL decision, including each coalesced
/// waiter. A recovered primary failure is not a SERVFAIL. For exhausted races
/// use the terminal error reported by the final tier, not every losing attempt.
#[derive(Debug, Clone, Copy)]
pub enum FailureReason {
    /// Forwarder returned a DNS SERVFAIL (not a transport error).
    Returned,
    /// Native resolution returned SERVFAIL or failed without a fallback.
    Recursive,
    /// Forwarding deadline expired.
    Timeout,
    /// Connection, exchange or decoding error.
    Transport,
    /// Forwarder refused the query.
    Refused,
    /// Forwarder returned FORMERR or NOTIMP.
    Protocol,
    /// No upstream configured or no racer produced a result.
    Unavailable,
}

#[derive(Debug)]
struct ClassifiedError(FailureReason, String);

impl std::fmt::Display for ClassifiedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}

impl FailureReason {
    pub(crate) fn error(self, detail: String) -> anyhow::Error {
        anyhow::Error::msg(ClassifiedError(self, detail))
    }

    pub fn from_race_error(error: &anyhow::Error) -> Self {
        error
            .downcast_ref::<ClassifiedError>()
            .map_or(Self::Unavailable, |e| e.0)
    }

    pub fn record(self) {
        let counter = match self {
            Self::Returned => &FAILURES.returned,
            Self::Recursive => &FAILURES.recursive,
            Self::Timeout => &FAILURES.timeout,
            Self::Transport => &FAILURES.transport,
            Self::Refused => &FAILURES.refused,
            Self::Protocol => &FAILURES.protocol,
            Self::Unavailable => &FAILURES.unavailable,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Native query failures, once per lookup before any forwarding fallback.
/// Excludes priming, NXDOMAIN/NODATA and successfully recovered DNSSEC failures.
#[derive(Default, Serialize)]
pub(crate) struct Recursive {
    /// Outer deadline or resolver/network timeout.
    pub timeout: AtomicU64,
    /// Outbound QPS guard rejected the query.
    pub rate_limited: AtomicU64,
    /// DNSSEC rejected the answer after any permitted revalidation.
    pub validation: AtomicU64,
    /// Depth, record or per-request query budget exhausted.
    pub limit: AtomicU64,
    /// Network/IO failure contacting authorities.
    pub transport: AtomicU64,
    /// DNS error response from an authority.
    pub rcode: AtomicU64,
    /// Other resolver errors (including unresolved referrals).
    pub other: AtomicU64,
}

pub(crate) static RECURSIVE: LazyLock<Recursive> = LazyLock::new(Recursive::default);

#[derive(Default)]
pub(crate) struct Efficiency {
    upstream: String,
    attempts: AtomicU64,
    wins: AtomicU64,
    win_us: AtomicU64,
}

impl Efficiency {
    pub(crate) fn win(&self, elapsed: Duration) {
        self.win_us
            .fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
        self.wins.fetch_add(1, Ordering::Release);
    }

    fn snapshot(&self) -> Value {
        let wins = self.wins.load(Ordering::Acquire);
        let mean = if wins == 0 {
            0.0
        } else {
            self.win_us.load(Ordering::Relaxed) as f64 / wins as f64 / 1000.0
        };
        json!({
            "upstream": self.upstream,
            "attempts": self.attempts.load(Ordering::Relaxed),
            "wins": wins,
            "win_ms": mean,
        })
    }
}

// Bound churn across reloads and dynamically selected forwarders. Keep only a
// process-keyed fingerprint of stamps and private URL components, even internally.
const MAX_ENDPOINTS: usize = 256;
static HASH: LazyLock<RandomState> = LazyLock::new(RandomState::new);
static ROWS: LazyLock<ArcSwap<HashMap<u64, Arc<Efficiency>>>> =
    LazyLock::new(|| ArcSwap::from_pointee(HashMap::new()));
static OTHER: LazyLock<Arc<Efficiency>> = LazyLock::new(|| {
    Arc::new(Efficiency {
        upstream: "other".into(),
        ..Default::default()
    })
});

fn public_label(label: &str, id: u64) -> String {
    let Some((scheme, rest)) = label.split_once("://") else {
        return format!("endpoint-{id:016x}");
    };
    if !matches!(scheme, "udp" | "tcp" | "tls" | "quic" | "https" | "h3") {
        return format!("endpoint-{id:016x}");
    }
    let addr = rest.split(['/', '#', '?']).next().unwrap_or_default();
    if addr.len() > 263 || addr.contains('@') || addr.chars().any(char::is_control) {
        return format!("endpoint-{id:016x}");
    }
    if addr == rest {
        label.to_owned()
    } else {
        format!("{scheme}://{addr}#{id:016x}")
    }
}

/// Count at dispatch, before a spawned racer can be canceled without polling.
/// Existing rows need only a read-side lookup and atomic operations.
pub(crate) fn attempt(label: &str) -> Arc<Efficiency> {
    let id = HASH.hash_one(label);
    let rows = ROWS.load();
    let row = if let Some(row) = rows.get(&id) {
        Arc::clone(row)
    } else if rows.len() >= MAX_ENDPOINTS {
        Arc::clone(&OTHER)
    } else {
        ROWS.rcu(|old| {
            if old.len() >= MAX_ENDPOINTS || old.contains_key(&id) {
                return Arc::clone(old);
            }
            let mut next = (**old).clone();
            next.insert(
                id,
                Arc::new(Efficiency {
                    upstream: public_label(label, id),
                    ..Default::default()
                }),
            );
            Arc::new(next)
        });
        Arc::clone(ROWS.load().get(&id).unwrap_or(&OTHER))
    };
    row.attempts.fetch_add(1, Ordering::Relaxed);
    row
}

/// Point-in-time snapshot of cumulative counters. `efficiency` counts dispatched
/// forwarders (including canceled losers and consistency samples), not individual
/// packets. Only the selected clean answer wins, never a preserved SERVFAIL.
/// `win_ms` is mean winning exchange time, zero without wins. Excess endpoints
/// share `other`. Concurrent updates may straddle a snapshot.
pub fn diagnostics() -> Value {
    let rows = ROWS.load();
    let mut efficiency: Vec<_> = rows.values().collect();
    if OTHER.attempts.load(Ordering::Relaxed) != 0 {
        efficiency.push(&OTHER);
    }
    efficiency.sort_unstable_by_key(|r| &r.upstream);
    let efficiency: Vec<_> = efficiency.into_iter().map(|r| r.snapshot()).collect();
    json!({"failures": &*FAILURES, "recursive": &*RECURSIVE, "efficiency": efficiency})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_averages_only_winners_and_hides_endpoint_secrets() {
        let label = "https://192.0.2.8:443/private-token#private-sni";
        attempt(label).win(Duration::from_micros(500));
        attempt(label);
        attempt(label).win(Duration::from_millis(3));
        attempt("sdns://private-stamp");

        let snapshot = diagnostics();
        assert!(!snapshot.to_string().contains("private-"));
        let row = snapshot["efficiency"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| {
                row["upstream"]
                    .as_str()
                    .unwrap()
                    .starts_with("https://192.0.2.8:443")
            })
            .unwrap();
        assert_eq!(row["attempts"], 3);
        assert_eq!(row["wins"], 2);
        assert_eq!(row["win_ms"], 1.75);
    }
}
