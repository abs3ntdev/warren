//! Per-client token-bucket rate limiting (`ratelimit` config).
//!
//! Hot path cost (measured in instructions with cachegrind, see `benches/lookup.rs`):
//! - disabled: one relaxed atomic load.
//! - LAN client (RFC 1918, loopback, link-local, ULA): a few integer compares, then return.
//!   These are skipped unless `limit_private` is set: limiting matters for public and
//!   tailnet (100.64.0.0/10, limited by default) exposure, not for the trusted LAN.
//! - other clients: `exempt` scan, one hash, 1 to 4 slot probes in a fixed lock-free table
//!   and one CAS on a packed `AtomicU64` (tokens, coarse ms tick). No locks, no allocation.
//!
//! Memory is fixed at start: `max_clients` (rounded up to a power of two) slots of 48 bytes.
//! A new client takes an empty slot among its 4 probe slots, else evicts the one idle the
//! longest (an idle bucket is full again, so forgetting it changes nothing).
//!
//! Every listener (UDP, TCP, DoT, DoH, DoQ) is covered: each checks `enabled()` per
//! message and calls `Resolver::handle_bytes_limited` only when enabled (so `handle_bytes`
//! is unchanged when off). `truncate` only makes sense on UDP; stream transports answer
//! REFUSED instead.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use arc_swap::ArcSwap;

use hickory_proto::op::{Message, MessageType, ResponseCode};
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A client must stay unlimited this long before a new "started being limited" warning.
const WARN_QUIET_MS: u64 = 60_000;
/// Considered "currently limiting" if limited within this window (API `limiting`).
const LIMITING_MS: u64 = 2_000;
/// Token fixed point: 1 token = 10,000 units (preserves sub-integer QPS down to 0.0001).
const UNIT: u64 = 10_000;
const PROBES: usize = 4;
/// Sentinel key while a slot is being initialized or evicted (real keys are always odd).
const KEY_INIT: u64 = 2;
/// Mask for aggregating IPv6 clients to their `/64` prefix.
const V6_PREFIX_MASK: u128 = 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;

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

/// Per-client token bucket. Off by default; when enabled: 200 qps, burst 400, LAN ranges not limited.
///
/// Off by default because the zero-lookup-regression rule is measured in instructions
/// (cachegrind, `benches/lookup.rs`, base 15,560 instr/lookup): disabled costs +13 (one atomic
/// load), enabled costs +37 for LAN clients and +285 for limited (public/tailnet) clients.
/// Turn it on for nodes whose listeners are reachable from the internet or a tailnet.
///
/// 200 qps sustained is ~10x what a busy household client produces (a browser cold start or
/// a smart TV boot is a burst of 50 to 150 names, absorbed by `burst`), so legitimate clients
/// never hit it, while a looping device, a compromised tailnet node or a reflection flood on an
/// exposed listener is capped. Private ranges (RFC 1918, loopback, link-local, ULA) skip the
/// limiter unless `limit_private`; literal-IP `cluster.peers` are always exempt (sibling nodes
/// legitimately aggregate many clients).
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
    /// Tracked clients (fixed table, 48 bytes each, rounded up to a power of two).
    /// Idle clients are evicted first.
    pub max_clients: usize,
    /// Also limit RFC 1918 / loopback / link-local / ULA clients (default false: the LAN is trusted).
    /// 100.64.0.0/10 (CGNAT, tailnet) is always limited.
    pub limit_private: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            qps: 200.0,
            burst: 400.0,
            exempt: vec![],
            action: RateLimitAction::Drop,
            max_clients: 16_384,
            limit_private: false,
        }
    }
}

/// RFC 1918, loopback, link-local, ULA (and their v4-mapped forms). Not CGNAT/tailnet.
#[inline]
pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => lan_v4(u32::from(v4)),
        IpAddr::V6(v6) => {
            let n = u128::from(v6);
            let top = (n >> 112) as u16;
            n == 1
                || (top & 0xfe00) == 0xfc00
                || (top & 0xffc0) == 0xfe80
                || ((n >> 32) == 0xffff && lan_v4(n as u32))
        }
    }
}

#[inline]
fn lan_v4(a: u32) -> bool {
    (a >> 24) == 10
        || (a >> 24) == 127
        || (a >> 20) == 0xac1
        || (a >> 16) == 0xc0a8
        || (a >> 16) == 0xa9fe
}

/// Coarse monotonic milliseconds (CLOCK_MONOTONIC_COARSE: no syscall, ~1-4 ms resolution).
#[inline]
fn now_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid out-pointer; COARSE clocks are always available on Linux.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut ts) };
    // +1 so a real tick is never 0 (0 = "never").
    ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000 + 1
}

/// One client: `key` (0 = empty) identifies the IP, `state` packs tokens (high 32 bits,
/// 1/1000 units) and the last refill tick (low 32 bits, ms, wrapping).
#[derive(Default)]
struct Slot {
    key: AtomicU64,
    state: AtomicU64,
    limited: AtomicU64,
    last_limited: AtomicU64,
    ip: [AtomicU64; 2],
}

struct Params {
    /// Refill rate in token fixed-point units per second (`qps * UNIT`).
    rate_per_s: u64,
    burst: u64,
    exempt: Vec<IpNet>,
    action: RateLimitAction,
    qps: f64,
}

/// One row of `/api/v1/ratelimit`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LimitedClient {
    pub client: IpAddr,
    pub limited: u64,
    /// Tokens left right now (refilled lazily).
    pub tokens: f64,
    /// Limited within the last 2 s.
    pub limiting: bool,
}

pub struct RateLimiter {
    enabled: AtomicBool,
    /// Mirror of `limit_private` readable without loading `params`.
    limit_private: AtomicBool,
    params: ArcSwap<Params>,
    slots: ArcSwap<Box<[Slot]>>,
    limited_total: AtomicU64,
    evicted_total: AtomicU64,
    /// Per-process hash seed (spoofed sources cannot aim at chosen slots).
    seed: u64,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            limit_private: AtomicBool::new(false),
            params: ArcSwap::from_pointee(Params {
                rate_per_s: 0,
                burst: UNIT,
                exempt: vec![],
                action: RateLimitAction::Drop,
                qps: 0.0,
            }),
            slots: ArcSwap::from_pointee(Box::new([])),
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
            host.parse()
                .ok()
                .or_else(|| host.rsplit_once(':')?.0.parse().ok())
        })
        .collect()
}

/// Canonicalize IPv4-mapped IPv6 addresses to IPv4, and aggregate IPv6 clients to `/64`
/// so a single `/64` host cannot bypass rate limits by rotating interface IDs.
#[inline]
fn bucket_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & V6_PREFIX_MASK)),
    }
}

#[inline]
fn ip_bits(ip: IpAddr) -> u128 {
    match bucket_ip(ip) {
        IpAddr::V4(v) => u128::from(v.to_ipv6_mapped()),
        IpAddr::V6(v) => u128::from(v),
    }
}

#[inline]
fn pack(tokens: u64, tick: u64) -> u64 {
    (tokens << 32) | (tick & 0xffff_ffff)
}

impl RateLimiter {
    #[inline]
    fn hash_ip(&self, hi: u64, lo: u64) -> u64 {
        // Mix `hi` and `lo` independently with keyed splitmix64-style bijections and
        // distinct odd multipliers so no (hi, lo) pair can cancel out independent of seed.
        let mut a = hi.wrapping_add(self.seed);
        a = (a ^ (a >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        a = (a ^ (a >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        a ^= a >> 31;

        let mut b = lo.wrapping_add(self.seed.rotate_left(31) ^ 0x9E37_79B9_7F4A_7C15);
        b = (b ^ (b >> 30)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        b = (b ^ (b >> 27)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        b ^= b >> 31;

        let mut h = a.wrapping_add(b.rotate_left(17));
        h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^ (h >> 27)
    }

    /// Install settings (start and reload). Buckets survive reloads unless the table size changes.
    pub fn configure(&self, cfg: &RateLimitConfig, peers: &[String]) {
        let mut exempt = cfg.exempt.clone();
        exempt.extend(peer_ips(peers).into_iter().map(IpNet::from));
        let on = cfg.enabled && cfg.qps > 0.0;
        if !on {
            // Clear `enabled` before shrinking `slots` so concurrent callers stop entering `take`.
            self.enabled.store(false, Ordering::Release);
        }
        let burst = ((cfg.burst.max(1.0) * UNIT as f64) as u64).min(u32::MAX as u64);
        let rate_per_s = ((cfg.qps * UNIT as f64).round() as u64).max(1);
        self.params.store(Arc::new(Params {
            rate_per_s,
            burst,
            exempt,
            action: cfg.action,
            qps: cfg.qps,
        }));
        let size = if on {
            cfg.max_clients.max(PROBES).next_power_of_two()
        } else {
            0
        };
        if self.slots.load().len() != size {
            self.slots
                .store(Arc::new((0..size).map(|_| Slot::default()).collect()));
        }
        self.limit_private
            .store(cfg.limit_private, Ordering::Relaxed);
        self.enabled.store(on, Ordering::Release);
    }

    #[inline]
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// `None` = allow, `Some(action)` = over the limit.
    #[inline]
    pub fn check(&self, client: IpAddr) -> Option<RateLimitAction> {
        if !self.enabled() || (!self.limit_private.load(Ordering::Relaxed) && is_lan(client)) {
            return None;
        }
        self.check_slow(client)
    }

    #[inline(never)]
    fn check_slow(&self, client: IpAddr) -> Option<RateLimitAction> {
        let canonical = client.to_canonical();
        let p = self.params.load();
        if p.exempt
            .iter()
            .any(|n| n.contains(&canonical) || (canonical != client && n.contains(&client)))
        {
            return None;
        }
        self.take(&p, canonical, now_ms())
    }

    fn take(&self, p: &Params, client: IpAddr, now: u64) -> Option<RateLimitAction> {
        let slots = self.slots.load();
        if slots.is_empty() {
            return None;
        }
        let mask = slots.len() - 1;
        let bits = ip_bits(client);
        let ip_hi = (bits >> 64) as u64;
        let ip_lo = bits as u64;
        let h = self.hash_ip(ip_hi, ip_lo);
        let key = (h ^ (h >> 29)) | 1;
        let base = (h >> 32) as usize;
        let mut slot = None;
        let mut oldest: Option<(&Slot, u64, u32)> = None;
        'probe: for i in 0..PROBES {
            let s = &slots[(base + i) & mask];
            let mut k = s.key.load(Ordering::Acquire);
            loop {
                while k == KEY_INIT {
                    std::hint::spin_loop();
                    k = s.key.load(Ordering::Acquire);
                }
                if k == key {
                    let h0 = s.ip[0].load(Ordering::Acquire);
                    let h1 = s.ip[1].load(Ordering::Acquire);
                    if h0 == ip_hi && h1 == ip_lo && s.key.load(Ordering::Acquire) == key {
                        slot = Some(s);
                        break 'probe;
                    }
                    // Hash collision with a different client (or concurrent eviction): keep probing.
                    let age = (now as u32).wrapping_sub(s.state.load(Ordering::Relaxed) as u32);
                    if oldest.is_none_or(|(_, _, a)| age > a) {
                        oldest = Some((s, k, age));
                    }
                    break;
                }
                if k == 0 {
                    match s
                        .key
                        .compare_exchange(0, KEY_INIT, Ordering::Acquire, Ordering::Acquire)
                    {
                        Ok(_) => {
                            self.init(s, ip_hi, ip_lo, p, now);
                            s.key.store(key, Ordering::Release);
                            slot = Some(s);
                            break 'probe;
                        }
                        Err(actual) => {
                            k = actual;
                            continue;
                        }
                    }
                }
                let age = (now as u32).wrapping_sub(s.state.load(Ordering::Relaxed) as u32);
                if oldest.is_none_or(|(_, _, a)| age > a) {
                    oldest = Some((s, k, age));
                }
                break;
            }
        }
        let s = match slot {
            Some(s) => s,
            None => {
                // Evict the longest-idle probe slot while guarding `s.ip` with KEY_INIT.
                let (s, old_key, _) = oldest?;
                if s.key
                    .compare_exchange(old_key, KEY_INIT, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    self.init(s, ip_hi, ip_lo, p, now);
                    s.key.store(key, Ordering::Release);
                    self.evicted_total.fetch_add(1, Ordering::Relaxed);
                    s
                } else {
                    return None;
                }
            }
        };
        let mut cur = s.state.load(Ordering::Relaxed);
        loop {
            let elapsed = (now as u32).wrapping_sub(cur as u32) as u64;
            let add = elapsed.saturating_mul(p.rate_per_s) / 1000;
            let raw = (cur >> 32).saturating_add(add);
            let tokens = raw.min(p.burst);
            // Advance tick only for elapsed ms that produced refill units (or when full),
            // so sub-ms / sub-1-qps refill progress is never lost.
            let tick = if raw >= p.burst {
                if elapsed > 0 { now } else { cur }
            } else if add > 0 {
                let consumed = add.saturating_mul(1000).div_ceil(p.rate_per_s).min(elapsed);
                (cur as u32).wrapping_add(consumed as u32) as u64
            } else {
                cur
            };
            let (next, ok) = if tokens >= UNIT {
                (pack(tokens - UNIT, tick), true)
            } else {
                (pack(tokens, tick), false)
            };
            match s
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) if ok => return None,
                Ok(_) => break,
                Err(x) => cur = x,
            }
        }
        s.limited.fetch_add(1, Ordering::Relaxed);
        self.limited_total.fetch_add(1, Ordering::Relaxed);
        let prev = s.last_limited.swap(now, Ordering::Relaxed);
        if prev == 0 || now.saturating_sub(prev) >= WARN_QUIET_MS {
            tracing::warn!(%client, qps = p.qps, burst = p.burst / UNIT, action = ?p.action, "client is being rate limited");
        }
        Some(p.action)
    }

    fn init(&self, s: &Slot, ip_hi: u64, ip_lo: u64, p: &Params, now: u64) {
        s.ip[0].store(ip_hi, Ordering::Relaxed);
        s.ip[1].store(ip_lo, Ordering::Relaxed);
        s.limited.store(0, Ordering::Relaxed);
        s.last_limited.store(0, Ordering::Relaxed);
        s.state.store(pack(p.burst, now), Ordering::Release);
    }

    pub fn limited_total(&self) -> u64 {
        self.limited_total.load(Ordering::Relaxed)
    }

    pub fn tracked(&self) -> usize {
        self.slots
            .load()
            .iter()
            .filter(|s| s.key.load(Ordering::Relaxed) & 1 == 1)
            .count()
    }

    /// Clients with at least one limited query, most limited first.
    pub fn top(&self, n: usize) -> Vec<LimitedClient> {
        self.top_at(n, now_ms())
    }

    fn top_at(&self, n: usize, now: u64) -> Vec<LimitedClient> {
        let p = self.params.load();
        let mut v: Vec<LimitedClient> = self
            .slots
            .load()
            .iter()
            .filter(|s| {
                s.key.load(Ordering::Acquire) & 1 == 1 && s.limited.load(Ordering::Relaxed) > 0
            })
            .map(|s| {
                let bits = ((s.ip[0].load(Ordering::Relaxed) as u128) << 64)
                    | s.ip[1].load(Ordering::Relaxed) as u128;
                let v6 = std::net::Ipv6Addr::from(bits);
                let client = v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6));
                let st = s.state.load(Ordering::Relaxed);
                let elapsed = (now as u32).wrapping_sub(st as u32) as u64;
                let add = elapsed.saturating_mul(p.rate_per_s) / 1000;
                let tokens = (st >> 32).saturating_add(add).min(p.burst);
                LimitedClient {
                    client,
                    limited: s.limited.load(Ordering::Relaxed),
                    tokens: tokens as f64 / UNIT as f64,
                    limiting: now.saturating_sub(s.last_limited.load(Ordering::Relaxed))
                        < LIMITING_MS,
                }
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
            "limit_private": cfg.limit_private,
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
        let _ = writeln!(
            o,
            "# HELP warren_ratelimit_enabled 1 if per-client rate limiting is on.\n# TYPE warren_ratelimit_enabled gauge\nwarren_ratelimit_enabled {}",
            self.enabled() as u8
        );
        let _ = writeln!(
            o,
            "# HELP warren_ratelimit_limited_total Queries rejected by the per-client rate limit.\n# TYPE warren_ratelimit_limited_total counter\nwarren_ratelimit_limited_total {}",
            self.limited_total()
        );
        let _ = writeln!(
            o,
            "# HELP warren_ratelimit_tracked_clients Clients with a live token bucket.\n# TYPE warren_ratelimit_tracked_clients gauge\nwarren_ratelimit_tracked_clients {}",
            self.tracked()
        );
        let _ = writeln!(
            o,
            "# HELP warren_ratelimit_client_limited_total Limited queries per client (top 20 clients).\n# TYPE warren_ratelimit_client_limited_total counter"
        );
        for c in self.top(20) {
            let _ = writeln!(
                o,
                "warren_ratelimit_client_limited_total{{client=\"{}\"}} {}",
                c.client, c.limited
            );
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
    if q.metadata.message_type != MessageType::Query || q.queries.len() != 1 {
        return None;
    }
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

    const S: u64 = 1000; // ms

    fn lim(qps: f64, burst: f64, max: usize) -> RateLimiter {
        let r = RateLimiter::default();
        r.configure(
            &RateLimitConfig {
                enabled: true,
                qps,
                burst,
                max_clients: max,
                ..Default::default()
            },
            &[],
        );
        r
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn at(r: &RateLimiter, c: &str, now: u64) -> Option<RateLimitAction> {
        let p = r.params.load();
        r.take(&p, ip(c), now)
    }

    #[test]
    fn bucket_burst_then_refill() {
        let r = lim(10.0, 5.0, 1000);
        let c = "203.0.113.9";
        for _ in 0..5 {
            assert_eq!(at(&r, c, S), None);
        }
        assert_eq!(at(&r, c, S), Some(RateLimitAction::Drop));
        // 100 ms at 10 qps refills exactly one token.
        assert_eq!(at(&r, c, S + 100), None);
        assert!(at(&r, c, S + 100).is_some());
        // Long idle caps at burst, not more.
        for _ in 0..5 {
            assert_eq!(at(&r, c, 100 * S), None);
        }
        assert!(at(&r, c, 100 * S).is_some());
        assert_eq!(r.limited_total(), 3);
        let top = r.top_at(10, 100 * S);
        assert_eq!(
            (top[0].client, top[0].limited, top[0].limiting),
            (ip(c), 3, true)
        );
        assert!(
            !r.top_at(10, 100 * S + LIMITING_MS)
                .first()
                .unwrap()
                .limiting
        );
    }

    #[test]
    fn sustained_rate_matches_qps() {
        let r = lim(100.0, 10.0, 1000);
        // 1000 qps offered (1 per ms) for 2 s: ~burst + 2 * qps admitted.
        let ok = (0..2000u64)
            .filter(|i| at(&r, "198.51.100.1", S + i).is_none())
            .count();
        assert!((205..=212).contains(&ok), "{ok}");
    }

    #[test]
    fn tick_wraparound_is_handled() {
        let r = lim(10.0, 2.0, 64);
        let t = (1u64 << 32) - 50; // 50 ms before the 32-bit tick wraps
        assert_eq!(at(&r, "198.51.100.7", t), None);
        assert_eq!(at(&r, "198.51.100.7", t), None);
        assert!(at(&r, "198.51.100.7", t).is_some());
        // 150 ms later (after the wrap): 1.5 tokens refilled.
        assert_eq!(at(&r, "198.51.100.7", t + 150), None);
        assert!(at(&r, "198.51.100.7", t + 150).is_some());
    }

    #[test]
    fn clients_are_independent() {
        let r = lim(1.0, 2.0, 1000);
        for _ in 0..10 {
            at(&r, "198.51.100.1", S);
        }
        assert!(at(&r, "198.51.100.1", S).is_some());
        assert_eq!(at(&r, "198.51.100.2", S), None);
    }

    #[test]
    fn lan_ranges_skip_unless_limit_private() {
        for c in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.1",
            "192.168.0.9",
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fd00::5",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_lan(ip(c)), "{c}");
        }
        for c in [
            "100.64.0.1",
            "172.32.0.1",
            "8.8.8.8",
            "2001:db8::1",
            "::ffff:8.8.8.8",
            "11.0.0.1",
        ] {
            assert!(!is_lan(ip(c)), "{c}");
        }
        let r = lim(1.0, 1.0, 64);
        for _ in 0..50 {
            assert_eq!(r.check(ip("192.168.0.9")), None);
        }
        assert_eq!(r.tracked(), 0, "LAN clients use no slots");
        // Tailnet is limited.
        assert_eq!(r.check(ip("100.64.0.7")), None);
        assert!(r.check(ip("100.64.0.7")).is_some());
        r.configure(
            &RateLimitConfig {
                enabled: true,
                qps: 1.0,
                burst: 1.0,
                limit_private: true,
                ..Default::default()
            },
            &[],
        );
        assert_eq!(r.check(ip("192.168.0.9")), None);
        assert!(r.check(ip("192.168.0.9")).is_some());
    }

    #[test]
    fn exemptions_custom_and_peers() {
        let r = RateLimiter::default();
        let cfg = RateLimitConfig {
            enabled: true,
            qps: 1.0,
            burst: 1.0,
            exempt: vec!["198.51.100.0/24".parse().unwrap()],
            ..Default::default()
        };
        r.configure(
            &cfg,
            &[
                "http://100.64.0.2:8053".into(),
                "http://dietpi:8053".into(),
                "http://[2001:db8::2]:8053".into(),
            ],
        );
        for c in ["198.51.100.4", "100.64.0.2", "2001:db8::2"] {
            for _ in 0..50 {
                assert_eq!(r.check(ip(c)), None, "{c}");
            }
        }
        assert_eq!(r.tracked(), 0, "exempt clients use no memory");
        assert_eq!(r.check(ip("100.64.0.3")), None);
        assert!(r.check(ip("100.64.0.3")).is_some());
    }

    #[test]
    fn eviction_bounds_memory_and_prefers_idle() {
        let r = lim(10.0, 10.0, 64);
        for i in 0..5000u32 {
            let c = IpAddr::from(std::net::Ipv4Addr::from(0x0b00_0000 + i));
            let p = r.params.load();
            r.take(&p, c, S + i as u64);
        }
        assert_eq!(r.slots.load().len(), 64);
        assert!(r.tracked() <= 64);
        assert!(r.evicted_total.load(Ordering::Relaxed) >= 5000 - 64);
        // A client active right now survives newcomers that only evict idle slots... mostly:
        // with 4 probes and a fresh flood it must keep its bucket while it is the youngest.
        let r = lim(1.0, 1.0, 1024);
        assert_eq!(at(&r, "203.0.113.1", 10 * S), None);
        assert!(at(&r, "203.0.113.1", 10 * S).is_some());
        for i in 0..200u32 {
            let p = r.params.load();
            r.take(
                &p,
                IpAddr::from(std::net::Ipv4Addr::from(0x0c00_0000 + i)),
                10 * S,
            );
        }
        assert!(
            at(&r, "203.0.113.1", 10 * S).is_some(),
            "still limited (bucket kept)"
        );
    }

    #[test]
    fn concurrent_takes_never_overspend() {
        let r = std::sync::Arc::new(lim(1.0, 1000.0, 64));
        let ok = std::sync::Arc::new(AtomicU64::new(0));
        std::thread::scope(|s| {
            for _ in 0..8 {
                let (r, ok) = (r.clone(), ok.clone());
                s.spawn(move || {
                    for _ in 0..500 {
                        if at(&r, "203.0.113.77", 5 * S).is_none() {
                            ok.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!(ok.load(Ordering::Relaxed), 1000);
    }

    #[test]
    fn disabled_is_a_noop() {
        let r = RateLimiter::default();
        r.configure(
            &RateLimitConfig {
                enabled: false,
                qps: 1.0,
                burst: 1.0,
                ..Default::default()
            },
            &[],
        );
        for _ in 0..100 {
            assert_eq!(r.check(ip("203.0.113.1")), None);
        }
        assert_eq!(r.slots.load().len(), 0, "no table when disabled");
    }

    #[test]
    fn responses_per_action() {
        let mut q = Message::query();
        q.metadata.id = 77;
        q.add_query(hickory_proto::op::Query::query(
            "a.test.".parse().unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        let w = q.to_vec().unwrap();
        assert!(respond(RateLimitAction::Drop, &w, false).is_none());
        let r = Message::from_vec(&respond(RateLimitAction::Refused, &w, false).unwrap()).unwrap();
        assert_eq!(
            (r.metadata.id, r.metadata.response_code),
            (77, ResponseCode::Refused)
        );
        let t = Message::from_vec(&respond(RateLimitAction::Truncate, &w, false).unwrap()).unwrap();
        assert!(t.metadata.truncation && t.answers.is_empty() && t.queries.len() == 1);
        let s = Message::from_vec(&respond(RateLimitAction::Truncate, &w, true).unwrap()).unwrap();
        assert!(!s.metadata.truncation && s.metadata.response_code == ResponseCode::Refused);
    }

    #[test]
    fn respond_drops_responses_and_non_single_question_packets() {
        let mut resp = Message::response(42, hickory_proto::op::OpCode::Query);
        resp.add_query(hickory_proto::op::Query::query(
            "a.test.".parse().unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        let resp_wire = resp.to_vec().unwrap();
        assert!(respond(RateLimitAction::Refused, &resp_wire, false).is_none());
        assert!(respond(RateLimitAction::Truncate, &resp_wire, false).is_none());

        let zero_q = Message::query().to_vec().unwrap();
        assert!(respond(RateLimitAction::Refused, &zero_q, false).is_none());

        let mut two_q = Message::query();
        two_q.add_query(hickory_proto::op::Query::query(
            "a.test.".parse().unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        two_q.add_query(hickory_proto::op::Query::query(
            "b.test.".parse().unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        assert!(respond(RateLimitAction::Refused, &two_q.to_vec().unwrap(), false).is_none());
    }

    #[test]
    fn live_disable_does_not_panic_in_take() {
        let r = lim(10.0, 2.0, 64);
        assert_eq!(at(&r, "203.0.113.1", S), None);
        // Simulate a thread entering `take` concurrently as `configure` disables the table.
        r.configure(&RateLimitConfig::default(), &[]);
        assert_eq!(r.slots.load().len(), 0);
        assert_eq!(at(&r, "203.0.113.1", S), None);
    }

    #[test]
    fn ipv6_aggregates_to_slash64_and_v4_mapped_unwraps() {
        let r = RateLimiter::default();
        r.configure(
            &RateLimitConfig {
                enabled: true,
                qps: 1.0,
                burst: 2.0,
                exempt: vec!["198.51.100.0/24".parse().unwrap()],
                ..Default::default()
            },
            &[],
        );
        // Two different hosts in the same /64 share one bucket.
        assert_eq!(at(&r, "2001:db8:abcd:1::1", S), None);
        assert_eq!(at(&r, "2001:db8:abcd:1:dead:beef:cafe:1234", S), None);
        assert!(at(&r, "2001:db8:abcd:1::ffff", S).is_some());
        // Different /64 gets its own bucket.
        assert_eq!(at(&r, "2001:db8:abcd:2::1", S), None);

        // IPv4-mapped IPv6 shares the IPv4 bucket and respects IPv4 exemptions.
        assert_eq!(at(&r, "203.0.113.5", S), None);
        assert_eq!(at(&r, "::ffff:203.0.113.5", S), None);
        assert!(at(&r, "203.0.113.5", S).is_some());
        for _ in 0..10 {
            assert_eq!(r.check(ip("::ffff:198.51.100.42")), None);
        }
    }

    #[test]
    fn hash_avoids_symmetric_ipv6_collisions_and_slot_verifies_ip() {
        let r = lim(1.0, 1.0, 64);
        // Symmetric halves (hi == lo) previously all XORed to 0 regardless of seed.
        assert_ne!(
            r.hash_ip(0x2001_0db8_0001_0000, 0x2001_0db8_0001_0000),
            r.hash_ip(0x2001_0db8_0002_0000, 0x2001_0db8_0002_0000)
        );
        // Force an artificial 64-bit key collision in the table with a different stored IP:
        // the real client must not inherit the exhausted slot.
        let victim = ip("203.0.113.50");
        let bits = ip_bits(victim);
        let h = r.hash_ip((bits >> 64) as u64, bits as u64);
        let key = (h ^ (h >> 29)) | 1;
        let slots = r.slots.load();
        let idx = ((h >> 32) as usize) & (slots.len() - 1);
        let other_bits = ip_bits(ip("203.0.113.51"));
        slots[idx].ip[0].store((other_bits >> 64) as u64, Ordering::Relaxed);
        slots[idx].ip[1].store(other_bits as u64, Ordering::Relaxed);
        slots[idx].state.store(pack(0, S), Ordering::Relaxed);
        slots[idx].key.store(key, Ordering::Release);

        assert_eq!(
            at(&r, "203.0.113.50", S),
            None,
            "hash collision must not share another client's exhausted bucket"
        );
    }

    #[test]
    fn sub_integer_qps_and_large_elapsed_refill_accurately() {
        let r = lim(0.5, 1.0, 64);
        let c = "203.0.113.88";
        assert_eq!(at(&r, c, S), None);
        assert!(at(&r, c, S).is_some());
        // After 1s at 0.5 qps only 0.5 tokens refilled: still limited (previously rounded to 1 qps).
        assert!(at(&r, c, S + 1000).is_some());
        // After 2s at 0.5 qps exactly 1.0 token refilled.
        assert_eq!(at(&r, c, S + 2000), None);
        assert!(at(&r, c, S + 2000).is_some());
        // Huge elapsed time saturates cleanly without overflow.
        let r_fast = lim(1_000_000.0, 5.0, 64);
        assert_eq!(at(&r_fast, c, S), None);
        assert_eq!(at(&r_fast, c, S + (u32::MAX as u64 - 10)), None);
    }
}
