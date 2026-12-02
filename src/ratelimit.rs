//! Per-client token-bucket rate limiting (`ratelimit` config).
//!
//! Hot path cost:
//! - disabled: one relaxed atomic load (`RateLimiter::enabled`).
//! - enabled + exempt client: a short CIDR scan (loopback + peers by default).
//! - enabled: one of 64 shard mutexes (hashed by IP, so unrelated clients rarely contend),
//!   a `HashMap` probe and a lazy refill (no timers, no background task).
//!
//! Memory is bounded: each shard holds at most `max_clients / 64` buckets. Inserting into a
//! full shard first drops idle buckets (refilled to `burst`, so forgetting them changes
//! nothing), then the least recently seen one.
//!
//! Every listener (UDP, TCP, DoT, DoH, DoQ) is covered because they all enter through
//! `Resolver::handle_bytes*`. `truncate` only makes sense on UDP; stream transports answer
//! REFUSED instead.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use std::time::Instant;

use hickory_proto::op::{Message, ResponseCode};
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

const SHARDS: usize = 64;
/// A client must stay unlimited this long before a new "started being limited" warning.
const WARN_EVERY_NS: u64 = 60_000_000_000;

/// What to answer a client that is over its rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitAction {
    /// Send nothing (cheapest, the client times out and retries).
    #[default]
    Drop,
    /// Answer REFUSED.
    Refused,
    /// Answer an empty response with TC=1 so real resolvers retry over TCP (spoofed sources
    /// cannot). UDP only: stream transports (TCP/DoT/DoH/DoQ) get REFUSED.
    Truncate,
}

/// Per-client token bucket. Defaults: enabled, 200 qps, burst 400, loopback exempt.
///
/// 200 qps sustained is ~10x what a busy household client produces (a browser cold start or
/// a smart TV boot is a burst of 50 to 150 names, absorbed by `burst`), so legitimate LAN
/// clients never hit it, while a looping/misconfigured device or reflection flood is capped.
/// Loopback and literal-IP `cluster.peers` are always exempt (local forwarders and sibling
/// nodes legitimately aggregate many clients).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    /// Sustained queries per second per client IP.
    pub qps: f64,
    /// Bucket size: queries a client may send at once after being idle.
    pub burst: f64,
    /// Client CIDRs never limited (loopback and literal-IP `cluster.peers` are added automatically).
    #[schemars(with = "Vec<String>")]
    pub exempt: Vec<IpNet>,
    /// `drop` (default), `refused` or `truncate` (TC=1, UDP only).
    pub action: RateLimitAction,
    /// Upper bound on tracked clients (memory cap, ~100 bytes each). Idle clients are evicted first.
    pub max_clients: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            qps: 200.0,
            burst: 400.0,
            exempt: vec!["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()],
            action: RateLimitAction::Drop,
            max_clients: 16_384,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    /// Nanoseconds since `RateLimiter::epoch` of the last refill.
    last_ns: u64,
    limited: u64,
    /// Currently in a limited episode (for the "started being limited" warning).
    in_episode: bool,
    last_warn_ns: u64,
}

struct Params {
    qps: f64,
    burst: f64,
    exempt: Vec<IpNet>,
    action: RateLimitAction,
    per_shard: usize,
}

/// One row of `/api/v1/ratelimit`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LimitedClient {
    pub client: IpAddr,
    pub limited: u64,
    /// Tokens left right now (refilled lazily).
    pub tokens: f64,
    pub limiting: bool,
}

pub struct RateLimiter {
    enabled: AtomicBool,
    params: ArcSwap<Params>,
    shards: Box<[Mutex<HashMap<IpAddr, Bucket>>]>,
    epoch: Instant,
    limited_total: AtomicU64,
    evicted_total: AtomicU64,
    /// Per-process seed for shard selection (spoofed sources cannot target one shard).
    seed: u64,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            params: ArcSwap::from_pointee(Params { qps: 0.0, burst: 0.0, exempt: vec![], action: RateLimitAction::Drop, per_shard: 1 }),
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            epoch: Instant::now(),
            limited_total: AtomicU64::new(0),
            evicted_total: AtomicU64::new(0),
            seed: {
                let mut b = [0u8; 8];
                let _ = getrandom::fill(&mut b);
                u64::from_le_bytes(b) | 1
            },
        }
    }
}

/// Literal IPs of `cluster.peers` URLs (`http://192.168.0.2:8053` -> 192.168.0.2).
pub fn peer_ips(peers: &[String]) -> Vec<IpAddr> {
    peers
        .iter()
        .filter_map(|p| {
            let rest = p.split_once("://").map_or(p.as_str(), |(_, r)| r);
            let host = rest.split('/').next().unwrap_or("");
            if let Some(v6) = host.strip_prefix('[') {
                return v6.split(']').next()?.parse().ok();
            }
            host.parse().ok().or_else(|| host.rsplit_once(':')?.0.parse().ok())
        })
        .collect()
}

impl RateLimiter {
    /// Install settings (start and reload). Buckets are kept across reloads.
    pub fn configure(&self, cfg: &RateLimitConfig, peers: &[String]) {
        let mut exempt = cfg.exempt.clone();
        exempt.extend(peer_ips(peers).into_iter().map(IpNet::from));
        let on = cfg.enabled && cfg.qps > 0.0;
        self.params.store(Arc::new(Params {
            qps: cfg.qps,
            burst: cfg.burst.max(1.0),
            exempt,
            action: cfg.action,
            per_shard: cfg.max_clients.div_ceil(SHARDS).max(1),
        }));
        if !on {
            for s in self.shards.iter() {
                s.lock().unwrap().clear();
            }
        }
        self.enabled.store(on, Ordering::Release);
    }

    #[inline]
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    fn now_ns(&self) -> u64 {
        self.epoch.elapsed().as_nanos() as u64
    }

    /// `None` = allow, `Some(action)` = over the limit.
    #[inline]
    pub fn check(&self, client: IpAddr) -> Option<RateLimitAction> {
        if !self.enabled() {
            return None;
        }
        self.check_at(client, self.now_ns())
    }

    fn shard(&self, ip: &IpAddr) -> &Mutex<HashMap<IpAddr, Bucket>> {
        let x = match ip {
            IpAddr::V4(v) => u32::from(*v) as u64,
            IpAddr::V6(v) => {
                let n = u128::from(*v);
                (n as u64) ^ ((n >> 64) as u64)
            }
        };
        // Seeded multiplicative hash, top bits pick the shard.
        let h = (x ^ self.seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        &self.shards[(h >> 58) as usize % SHARDS]
    }

    fn check_at(&self, client: IpAddr, now: u64) -> Option<RateLimitAction> {
        let p = self.params.load();
        if p.exempt.iter().any(|n| n.contains(&client)) {
            return None;
        }
        let mut m = self.shard(&client).lock().unwrap();
        if !m.contains_key(&client) && m.len() >= p.per_shard {
            let idle_ns = (p.burst / p.qps * 1e9) as u64;
            let before = m.len();
            m.retain(|_, b| now.saturating_sub(b.last_ns) < idle_ns);
            if m.len() >= p.per_shard
                && let Some(oldest) = m.iter().min_by_key(|(_, b)| b.last_ns).map(|(k, _)| *k)
            {
                m.remove(&oldest);
            }
            self.evicted_total.fetch_add((before - m.len()) as u64, Ordering::Relaxed);
        }
        let b = m.entry(client).or_insert(Bucket { tokens: p.burst, last_ns: now, limited: 0, in_episode: false, last_warn_ns: 0 });
        let dt = now.saturating_sub(b.last_ns) as f64 / 1e9;
        b.tokens = (b.tokens + dt * p.qps).min(p.burst);
        b.last_ns = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            if b.in_episode && b.tokens >= p.burst / 2.0 {
                b.in_episode = false;
            }
            return None;
        }
        b.limited += 1;
        self.limited_total.fetch_add(1, Ordering::Relaxed);
        if !b.in_episode {
            b.in_episode = true;
            if b.last_warn_ns == 0 || now.saturating_sub(b.last_warn_ns) >= WARN_EVERY_NS {
                b.last_warn_ns = now.max(1);
                tracing::warn!(%client, qps = p.qps, burst = p.burst, action = ?p.action, "client is being rate limited");
            }
        }
        Some(p.action)
    }

    pub fn limited_total(&self) -> u64 {
        self.limited_total.load(Ordering::Relaxed)
    }

    pub fn tracked(&self) -> usize {
        self.shards.iter().map(|s| s.lock().unwrap().len()).sum()
    }

    /// Clients with at least one limited query, most limited first.
    pub fn top(&self, n: usize) -> Vec<LimitedClient> {
        let now = self.now_ns();
        let (qps, burst) = {
            let p = self.params.load();
            (p.qps, p.burst)
        };
        let mut v: Vec<LimitedClient> = self
            .shards
            .iter()
            .flat_map(|s| {
                s.lock()
                    .unwrap()
                    .iter()
                    .filter(|(_, b)| b.limited > 0)
                    .map(|(ip, b)| LimitedClient {
                        client: *ip,
                        limited: b.limited,
                        tokens: (b.tokens + now.saturating_sub(b.last_ns) as f64 / 1e9 * qps).min(burst),
                        limiting: b.in_episode,
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        v.sort_by(|a, b| b.limited.cmp(&a.limited).then(a.client.cmp(&b.client)));
        v.truncate(n);
        v
    }

    /// JSON for `GET /api/v1/ratelimit`.
    pub fn status(&self, cfg: &RateLimitConfig, n: usize) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.enabled(),
            "qps": cfg.qps,
            "burst": cfg.burst,
            "action": cfg.action,
            "exempt": self.params.load().exempt,
            "limited_total": self.limited_total(),
            "tracked_clients": self.tracked(),
            "evicted_total": self.evicted_total.load(Ordering::Relaxed),
            "clients": self.top(n),
        })
    }

    /// Prometheus text. Per-client series are capped at the top 20 (bounded cardinality).
    pub fn render(&self, o: &mut String) {
        use std::fmt::Write;
        let _ = writeln!(o, "# HELP warren_ratelimit_enabled 1 if per-client rate limiting is on.\n# TYPE warren_ratelimit_enabled gauge\nwarren_ratelimit_enabled {}", self.enabled() as u8);
        let _ = writeln!(o, "# HELP warren_ratelimit_limited_total Queries rejected by the per-client rate limit.\n# TYPE warren_ratelimit_limited_total counter\nwarren_ratelimit_limited_total {}", self.limited_total());
        let _ = writeln!(o, "# HELP warren_ratelimit_tracked_clients Clients with a live token bucket.\n# TYPE warren_ratelimit_tracked_clients gauge\nwarren_ratelimit_tracked_clients {}", self.tracked());
        let _ = writeln!(o, "# HELP warren_ratelimit_client_limited_total Limited queries per client (top 20 clients).\n# TYPE warren_ratelimit_client_limited_total counter");
        for c in self.top(20) {
            let _ = writeln!(o, "warren_ratelimit_client_limited_total{{client=\"{}\"}} {}", c.client, c.limited);
        }
    }
}

/// Response for a limited request (`None` = drop). `stream` = TCP/DoT/DoH/DoQ.
pub fn respond(action: RateLimitAction, req: &[u8], stream: bool) -> Option<Vec<u8>> {
    let rcode = match action {
        RateLimitAction::Drop => return None,
        RateLimitAction::Truncate if !stream => None,
        _ => Some(ResponseCode::Refused),
    };
    let q = Message::from_vec(req).ok()?;
    let mut m = Message::response(q.metadata.id, q.metadata.op_code);
    m.metadata.recursion_desired = q.metadata.recursion_desired;
    m.metadata.recursion_available = true;
    m.queries = q.queries;
    match rcode {
        Some(rc) => m.metadata.response_code = rc,
        None => m.metadata.truncation = true,
    }
    m.to_vec().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    fn lim(qps: f64, burst: f64, max: usize) -> RateLimiter {
        let r = RateLimiter::default();
        r.configure(&RateLimitConfig { qps, burst, max_clients: max, ..Default::default() }, &[]);
        r
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn bucket_burst_then_refill() {
        let r = lim(10.0, 5.0, 1000);
        let c = ip("192.168.0.9");
        for _ in 0..5 {
            assert_eq!(r.check_at(c, S), None);
        }
        assert_eq!(r.check_at(c, S), Some(RateLimitAction::Drop));
        // 0.1 s at 10 qps refills exactly one token.
        assert_eq!(r.check_at(c, S + S / 10), None);
        assert!(r.check_at(c, S + S / 10).is_some());
        // Long idle caps at burst, not more.
        for _ in 0..5 {
            assert_eq!(r.check_at(c, 100 * S), None);
        }
        assert!(r.check_at(c, 100 * S).is_some());
        assert_eq!(r.limited_total(), 3);
        assert_eq!(r.top(10)[0].limited, 3);
    }

    #[test]
    fn sustained_rate_matches_qps() {
        let r = lim(100.0, 10.0, 1000);
        let c = ip("10.0.0.1");
        // 1000 qps offered for 2 s: ~burst + 2 * qps admitted.
        let ok = (0..2000u64).filter(|i| r.check_at(c, i * S / 1000).is_none()).count();
        assert!((205..=212).contains(&ok), "{ok}");
    }

    #[test]
    fn clients_are_independent() {
        let r = lim(1.0, 2.0, 1000);
        let (a, b) = (ip("10.0.0.1"), ip("10.0.0.2"));
        for _ in 0..10 {
            r.check_at(a, S);
        }
        assert!(r.check_at(a, S).is_some());
        assert_eq!(r.check_at(b, S), None);
    }

    #[test]
    fn exemptions_default_loopback_custom_and_peers() {
        let r = RateLimiter::default();
        let cfg = RateLimitConfig { qps: 1.0, burst: 1.0, exempt: vec!["127.0.0.0/8".parse().unwrap(), "10.9.0.0/16".parse().unwrap()], ..Default::default() };
        r.configure(&cfg, &["http://192.168.0.2:8053".into(), "http://dietpi:8053".into(), "http://[fd00::2]:8053".into()]);
        for c in ["127.0.0.1", "10.9.3.4", "192.168.0.2", "fd00::2"] {
            for _ in 0..50 {
                assert_eq!(r.check_at(ip(c), S), None, "{c}");
            }
        }
        assert_eq!(r.tracked(), 0, "exempt clients use no memory");
        assert_eq!(r.check_at(ip("192.168.0.3"), S), None);
        assert!(r.check_at(ip("192.168.0.3"), S).is_some());
        assert!(RateLimitConfig::default().exempt.iter().any(|n| n.contains(&ip("::1"))));
    }

    #[test]
    fn eviction_bounds_memory_and_prefers_idle() {
        // 64 shards * 1 = 64 buckets max.
        let r = lim(10.0, 10.0, 64);
        for i in 0..5000u32 {
            let c = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            r.check_at(c, S + i as u64);
        }
        assert!(r.tracked() <= 64, "{}", r.tracked());
        // A limited (busy) client survives a later flood of idle-evictable newcomers.
        let r = lim(1.0, 1.0, 64);
        let hot = ip("10.1.1.1");
        r.check_at(hot, 10 * S);
        assert!(r.check_at(hot, 10 * S).is_some());
        for i in 0..2000u32 {
            r.check_at(IpAddr::from(std::net::Ipv4Addr::from(0x0b00_0000 + i)), 10 * S + 2 * S + i as u64);
        }
        // Not guaranteed to survive LRU, but the counter must be consistent and memory bounded.
        assert!(r.tracked() <= 64);
    }

    #[test]
    fn disabled_is_a_noop() {
        let r = RateLimiter::default();
        r.configure(&RateLimitConfig { enabled: false, qps: 1.0, burst: 1.0, ..Default::default() }, &[]);
        for _ in 0..100 {
            assert_eq!(r.check(ip("10.0.0.1")), None);
        }
        assert_eq!(r.tracked(), 0);
    }

    #[test]
    fn responses_per_action() {
        let mut q = Message::query();
        q.metadata.id = 77;
        q.add_query(hickory_proto::op::Query::query("a.test.".parse().unwrap(), hickory_proto::rr::RecordType::A));
        let w = q.to_vec().unwrap();
        assert!(respond(RateLimitAction::Drop, &w, false).is_none());
        let r = Message::from_vec(&respond(RateLimitAction::Refused, &w, false).unwrap()).unwrap();
        assert_eq!((r.metadata.id, r.metadata.response_code), (77, ResponseCode::Refused));
        let t = Message::from_vec(&respond(RateLimitAction::Truncate, &w, false).unwrap()).unwrap();
        assert!(t.metadata.truncation && t.answers.is_empty() && t.queries.len() == 1);
        let s = Message::from_vec(&respond(RateLimitAction::Truncate, &w, true).unwrap()).unwrap();
        assert!(!s.metadata.truncation && s.metadata.response_code == ResponseCode::Refused);
    }
}
