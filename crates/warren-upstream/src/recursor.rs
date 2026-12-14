//! Native iterative recursive DNS resolver with optional local cryptographic DNSSEC validation.
//!
//! Backed by `hickory-resolver`'s `Recursor` (configurable RFC 9156 relaxed or strict QNAME
//! minimization, optional DNS 0x20 case randomization, RFC 9539 opportunistic encryption,
//! RFC 8020 NXDOMAIN short-circuiting, and RFC 4035 cryptographic validation via `ring` and
//! the IANA root trust anchor).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use futures::stream::{FuturesUnordered, StreamExt};
use hickory_proto::dnssec::Nsec3HashAlgorithm;
use hickory_proto::dnssec::rdata::{DNSSECRData, NSEC3};
use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::domain::Label;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::config::{OpportunisticEncryption, OpportunisticEncryptionConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::recursor::{
    DnssecConfig, DnssecPolicy, QNameMinimization, Recursor, RecursorError, RecursorOptions,
};
use serde::{Deserialize, Serialize};

use warren_config::{QNameMinimizationMode, RecursorConfig};

use crate::diagnostics::RECURSIVE;

/// Built-in IANA root server hints (`a..m.root-servers.net`, IPv4 + IPv6).
pub const IANA_ROOT_HINTS: [IpAddr; 26] = [
    // a.root-servers.net
    IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4)),
    IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0503, 0xba3e, 0, 0, 0, 0x0002, 0x0030,
    )),
    // b.root-servers.net
    IpAddr::V4(Ipv4Addr::new(170, 247, 170, 2)),
    IpAddr::V6(Ipv6Addr::new(0x2801, 0x01b8, 0x0010, 0, 0, 0, 0, 0x000b)),
    // c.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 33, 4, 12)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x0002, 0, 0, 0, 0, 0x000c)),
    // d.root-servers.net
    IpAddr::V4(Ipv4Addr::new(199, 7, 91, 13)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x002d, 0, 0, 0, 0, 0x000d)),
    // e.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 203, 230, 10)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x00a8, 0, 0, 0, 0, 0x000e)),
    // f.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 5, 5, 241)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x002f, 0, 0, 0, 0, 0x000f)),
    // g.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 112, 36, 4)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x0012, 0, 0, 0, 0, 0x0d0d)),
    // h.root-servers.net
    IpAddr::V4(Ipv4Addr::new(198, 97, 190, 53)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x0001, 0, 0, 0, 0, 0x0053)),
    // i.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 36, 148, 17)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x07fe, 0, 0, 0, 0, 0, 0x0053)),
    // j.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 58, 128, 30)),
    IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0503, 0x0c27, 0, 0, 0, 0x0002, 0x0030,
    )),
    // k.root-servers.net
    IpAddr::V4(Ipv4Addr::new(193, 0, 14, 129)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x07fd, 0, 0, 0, 0, 0, 0x0001)),
    // l.root-servers.net
    IpAddr::V4(Ipv4Addr::new(199, 7, 83, 42)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x009f, 0, 0, 0, 0, 0x0042)),
    // m.root-servers.net
    IpAddr::V4(Ipv4Addr::new(202, 12, 27, 33)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0dc3, 0, 0, 0, 0, 0, 0x0035)),
];

/// Parse A and AAAA root server IP addresses from a BIND-format `root.hints` file.
pub fn parse_root_hints(text: &str) -> Result<Vec<IpAddr>> {
    let mut addrs = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        // Standard BIND root.hints lines look like:
        //   A.ROOT-SERVERS.NET.  3600000  A     198.41.0.4
        //   A.ROOT-SERVERS.NET.  3600000  IN A  198.41.0.4
        //   A.ROOT-SERVERS.NET.  3600000  AAAA  2001:503:ba3e::2:30
        let rtype = tokens[tokens.len() - 2];
        let rdata = tokens[tokens.len() - 1];
        let ip = if rtype.eq_ignore_ascii_case("A") {
            rdata.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
        } else if rtype.eq_ignore_ascii_case("AAAA") {
            rdata.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
        } else {
            None
        };
        if let Some(ip) = ip
            && !addrs.contains(&ip)
        {
            addrs.push(ip);
        }
    }
    if addrs.is_empty() {
        bail!("root hints file contains no valid A or AAAA records");
    }
    Ok(addrs)
}

const PRIME_TIMEOUT: Duration = Duration::from_secs(4);
const PRIME_CONCURRENCY: usize = 4;
const PRIME_TLDS: &[&str] = &[
    "com.", "net.", "org.", "io.", "dev.", "app.", "co.", "gg.", "cloud.", "me.",
];

/// Probe the host routing table for IPv6 reachability without sending any packets.
fn has_ipv6_route() -> bool {
    std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect("[2001:4860:4860::8888]:53"))
        .is_ok()
}

fn build_recursor_options(
    roots: &[IpAddr],
    cfg: &RecursorConfig,
    allow_loopback: bool,
    ipv4_only: bool,
) -> (Vec<IpAddr>, RecursorOptions) {
    let effective_roots = if ipv4_only {
        let v4: Vec<IpAddr> = roots.iter().copied().filter(IpAddr::is_ipv4).collect();
        if v4.is_empty() { roots.to_vec() } else { v4 }
    } else {
        roots.to_vec()
    };
    let qname_minimization = match cfg.qname_minimization {
        QNameMinimizationMode::Relaxed => QNameMinimization::Relaxed,
        QNameMinimizationMode::Strict => QNameMinimization::Strict,
    };
    let opportunistic_encryption = if cfg.opportunistic_encryption {
        OpportunisticEncryption::Enabled {
            config: OpportunisticEncryptionConfig::default(),
        }
    } else {
        OpportunisticEncryption::Disabled
    };
    let mut opts = RecursorOptions {
        ns_cache_size: cfg.ns_cache_size.max(1),
        response_cache_size: cfg.record_cache_size.max(1) as u64,
        recursion_limit: cfg.max_recursion_depth.max(1),
        ns_recursion_limit: cfg.max_recursion_depth.max(1),
        qname_minimization,
        case_randomization: cfg.case_randomization,
        opportunistic_encryption,
        ..RecursorOptions::default()
    };
    if ipv4_only {
        opts.deny_server.push("::/0".parse().unwrap());
    }
    if allow_loopback {
        opts.allow_server.push("127.0.0.0/8".parse().unwrap());
        opts.allow_server.push("::1/128".parse().unwrap());
    }
    (effective_roots, opts)
}

/// Lock-free 1-second fixed-window outbound QPS guard.
///
/// Packs `(window_sec: u32, count: u32)` into a single `AtomicU64` so rate limiting
/// adds zero heap allocations and zero mutex contention on the recursive query path.
struct OutboundQpsLimiter {
    max_qps: u32,
    epoch: Instant,
    state: AtomicU64,
}

impl OutboundQpsLimiter {
    fn new(max_qps: u32) -> Self {
        debug_assert!(max_qps > 0);
        Self {
            max_qps,
            epoch: Instant::now(),
            state: AtomicU64::new(0),
        }
    }

    fn max_qps(&self) -> u32 {
        self.max_qps
    }

    fn try_acquire(&self) -> bool {
        let sec = self.epoch.elapsed().as_secs() as u32;
        self.try_acquire_at(sec)
    }

    fn try_acquire_at(&self, sec: u32) -> bool {
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            let cur_sec = (cur >> 32) as u32;
            let cur_count = cur as u32;
            let delta = sec.wrapping_sub(cur_sec);
            let is_newer = delta > 0 && delta < 0x8000_0000;
            let (next_sec, next_count) = if is_newer {
                (sec, 1)
            } else {
                if cur_count >= self.max_qps {
                    return false;
                }
                (cur_sec, cur_count + 1)
            };
            let next = (u64::from(next_sec) << 32) | u64::from(next_count);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Lock-free telemetry counters for [`LocalRecursor`].
#[derive(Default)]
struct RecursorStats {
    queries_total: AtomicU64,
    dnssec_secure: AtomicU64,
    dnssec_insecure: AtomicU64,
    dnssec_bogus: AtomicU64,
    dnssec_ds_fallback: AtomicU64,
    cname_revalidated: AtomicU64,
    timeouts: AtomicU64,
    errors: AtomicU64,
    primed: AtomicBool,
    last_primed_unix: AtomicU64,
    prime_ok: AtomicU64,
    prime_failed: AtomicU64,
    prime_elapsed_ms: AtomicU64,
    reprime_count: AtomicU64,
    outbound_rate_limited: AtomicU64,
}

/// Point-in-time snapshot of [`LocalRecursor`] configuration and runtime counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RecursorSnapshot {
    pub dnssec: bool,
    /// `"configured"`, `"auto-detected"`, or `"off"`.
    pub ipv4_only_mode: String,
    pub roots: usize,
    pub ns_cache_size: usize,
    pub record_cache_size: usize,
    pub validation_cache_size: usize,
    /// `"relaxed"` or `"strict"`.
    pub qname_minimization: String,
    pub case_randomization: bool,
    pub opportunistic_encryption: bool,
    pub encrypted_nameservers: usize,
    pub queries_total: u64,
    pub dnssec_secure: u64,
    pub dnssec_insecure: u64,
    pub dnssec_bogus: u64,
    pub dnssec_ds_fallback: u64,
    pub cname_revalidated: u64,
    pub timeouts: u64,
    pub errors: u64,
    pub primed: bool,
    pub primed_at_unix: Option<u64>,
    pub last_primed_unix: Option<u64>,
    pub prime_ok: u64,
    pub prime_failed: u64,
    pub prime_elapsed_ms: u64,
    pub reprime_count: u64,
    pub reprime_interval_secs: u64,
    pub max_outbound_qps: u32,
    pub outbound_rate_limited: u64,
}

/// Native iterative recursive resolver with optional local DNSSEC validation.
pub struct LocalRecursor {
    /// Primary recursor (validating when `dnssec` is true, security-unaware when false).
    primary: Recursor<TokioRuntimeProvider>,
    /// Secondary non-validating recursor used for `CD=1` queries when `dnssec` is enabled.
    unchecked: Option<Recursor<TokioRuntimeProvider>>,
    dnssec: bool,
    ipv4_only_mode: &'static str,
    root_count: usize,
    ns_cache_size: usize,
    record_cache_size: usize,
    validation_cache_size: usize,
    qname_minimization: &'static str,
    case_randomization: bool,
    opportunistic_encryption: bool,
    prime_enabled: bool,
    reprime_interval_secs: u64,
    max_outbound_qps: u32,
    outbound_limiter: Option<OutboundQpsLimiter>,
    stats: RecursorStats,
}

impl LocalRecursor {
    /// Construct a `LocalRecursor` from [`RecursorConfig`].
    pub fn new(cfg: &RecursorConfig) -> Result<Self> {
        let roots: Vec<IpAddr> = match &cfg.root_hints_file {
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading root hints {}", path.display()))?;
                parse_root_hints(&text)
                    .with_context(|| format!("parsing root hints {}", path.display()))?
            }
            None => IANA_ROOT_HINTS.to_vec(),
        };
        Self::with_roots(&roots, cfg, false)
    }

    /// Construct a `LocalRecursor` with explicit root server IPs.
    pub(crate) fn with_roots(
        roots: &[IpAddr],
        cfg: &RecursorConfig,
        allow_loopback: bool,
    ) -> Result<Self> {
        if roots.is_empty() {
            bail!("recursor requires at least one root hint address");
        }
        let ipv4_only_mode = if cfg.ipv4_only {
            "configured"
        } else if !allow_loopback && !has_ipv6_route() {
            "auto-detected"
        } else {
            "off"
        };
        let ipv4_only = ipv4_only_mode != "off";
        let (effective_roots, opts) = build_recursor_options(roots, cfg, allow_loopback, ipv4_only);
        if ipv4_only {
            tracing::info!(
                mode = ipv4_only_mode,
                roots = effective_roots.len(),
                "recursive resolver using IPv4-only mode"
            );
        }
        let root_count = effective_roots.len();
        let ns_cache_size = opts.ns_cache_size;
        let record_cache_size = opts.response_cache_size as usize;
        let qname_minimization = match cfg.qname_minimization {
            QNameMinimizationMode::Relaxed => "relaxed",
            QNameMinimizationMode::Strict => "strict",
        };
        let outbound_limiter =
            (cfg.max_outbound_qps > 0).then(|| OutboundQpsLimiter::new(cfg.max_outbound_qps));

        let provider = TokioRuntimeProvider::default();
        let (primary, unchecked, validation_cache_size) = if cfg.dnssec {
            let validation_cache_size = cfg.validation_cache_size.max(1);
            let mut dnssec_cfg = DnssecConfig::default();
            dnssec_cfg.validation_cache_size = Some(validation_cache_size);
            let primary = Recursor::new(
                &effective_roots,
                DnssecPolicy::ValidateWithStaticKey(dnssec_cfg),
                None,
                opts.clone(),
                provider.clone(),
            )
            .map_err(|e| anyhow!("initializing validating recursor: {e}"))?;
            let unchecked = Recursor::new(
                &effective_roots,
                DnssecPolicy::ValidationDisabled,
                None,
                opts,
                provider,
            )
            .map_err(|e| anyhow!("initializing unchecked recursor: {e}"))?;
            (primary, Some(unchecked), validation_cache_size)
        } else {
            let primary = Recursor::new(
                &effective_roots,
                DnssecPolicy::SecurityUnaware,
                None,
                opts,
                provider,
            )
            .map_err(|e| anyhow!("initializing recursor: {e}"))?;
            (primary, None, 0)
        };

        Ok(Self {
            primary,
            unchecked,
            dnssec: cfg.dnssec,
            ipv4_only_mode,
            root_count,
            ns_cache_size,
            record_cache_size,
            validation_cache_size,
            qname_minimization,
            case_randomization: cfg.case_randomization,
            opportunistic_encryption: cfg.opportunistic_encryption,
            prime_enabled: cfg.prime,
            reprime_interval_secs: cfg.reprime_interval_secs,
            max_outbound_qps: cfg.max_outbound_qps,
            outbound_limiter,
            stats: RecursorStats::default(),
        })
    }

    /// Whether cryptographic DNSSEC validation is enabled.
    pub fn is_validating(&self) -> bool {
        self.dnssec
    }

    /// Configured periodic root/TLD re-priming interval in seconds (`0` disables periodic re-priming).
    pub fn reprime_interval_secs(&self) -> u64 {
        self.reprime_interval_secs
    }

    /// Whether startup/reload priming is enabled for this recursor.
    pub fn prime_enabled(&self) -> bool {
        self.prime_enabled
    }

    /// Point-in-time snapshot of recursor configuration and lock-free telemetry counters.
    pub fn snapshot(&self) -> RecursorSnapshot {
        let primed = self.stats.primed.load(Ordering::Acquire);
        let last_primed_unix = if primed {
            let ts = self.stats.last_primed_unix.load(Ordering::Relaxed);
            (ts > 0).then_some(ts)
        } else {
            None
        };
        let encrypted_nameservers = self
            .primary
            .pool_context()
            .transport_state
            .try_lock()
            .map(|s| s.nameserver_count())
            .unwrap_or(0);
        RecursorSnapshot {
            dnssec: self.dnssec,
            ipv4_only_mode: self.ipv4_only_mode.to_string(),
            roots: self.root_count,
            ns_cache_size: self.ns_cache_size,
            record_cache_size: self.record_cache_size,
            validation_cache_size: self.validation_cache_size,
            qname_minimization: self.qname_minimization.to_string(),
            case_randomization: self.case_randomization,
            opportunistic_encryption: self.opportunistic_encryption,
            encrypted_nameservers,
            queries_total: self.stats.queries_total.load(Ordering::Relaxed),
            dnssec_secure: self.stats.dnssec_secure.load(Ordering::Relaxed),
            dnssec_insecure: self.stats.dnssec_insecure.load(Ordering::Relaxed),
            dnssec_bogus: self.stats.dnssec_bogus.load(Ordering::Relaxed),
            dnssec_ds_fallback: self.stats.dnssec_ds_fallback.load(Ordering::Relaxed),
            cname_revalidated: self.stats.cname_revalidated.load(Ordering::Relaxed),
            timeouts: self.stats.timeouts.load(Ordering::Relaxed),
            errors: self.stats.errors.load(Ordering::Relaxed),
            primed,
            primed_at_unix: last_primed_unix,
            last_primed_unix,
            prime_ok: self.stats.prime_ok.load(Ordering::Relaxed),
            prime_failed: self.stats.prime_failed.load(Ordering::Relaxed),
            prime_elapsed_ms: self.stats.prime_elapsed_ms.load(Ordering::Relaxed),
            reprime_count: self.stats.reprime_count.load(Ordering::Relaxed),
            reprime_interval_secs: self.reprime_interval_secs,
            max_outbound_qps: self.max_outbound_qps,
            outbound_rate_limited: self.stats.outbound_rate_limited.load(Ordering::Relaxed),
        }
    }

    fn record_answer_outcome(&self, msg: &Message) {
        record_error_rcode(msg);
        if msg.metadata.authentic_data {
            self.stats.dnssec_secure.fetch_add(1, Ordering::Relaxed);
        } else if matches!(
            msg.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ) {
            self.stats.dnssec_insecure.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Spawn a non-blocking background pass to prime root and common TLD nameserver caches.
    pub fn spawn_prime(self: &Arc<Self>) {
        let rec = Arc::clone(self);
        tokio::spawn(async move {
            rec.prime().await;
        });
    }

    async fn run_prime_pass(&self, timeout: Duration) -> (usize, usize, u64) {
        let started = Instant::now();
        let mut ok = 0usize;
        let mut failed = 0usize;

        let root_ns = Query::query(Name::root(), RecordType::NS);
        match self
            .query_inner(&root_ns, self.dnssec, false, timeout, false)
            .await
        {
            Ok(_) => ok += 1,
            Err(_) => failed += 1,
        }
        if self.dnssec {
            let root_dnskey = Query::query(Name::root(), RecordType::DNSKEY);
            match self
                .query_inner(&root_dnskey, true, false, timeout, false)
                .await
            {
                Ok(_) => ok += 1,
                Err(_) => failed += 1,
            }
        }

        let dnssec = self.dnssec;
        let mut inflight = FuturesUnordered::new();
        for &tld in PRIME_TLDS {
            while inflight.len() >= PRIME_CONCURRENCY {
                if let Some(succeeded) = inflight.next().await {
                    if succeeded {
                        ok += 1;
                    } else {
                        failed += 1;
                    }
                }
            }
            inflight.push(async move {
                let Ok(name) = Name::from_ascii(tld) else {
                    return false;
                };
                let q = Query::query(name, RecordType::NS);
                self.query_inner(&q, dnssec, false, timeout, false)
                    .await
                    .is_ok()
            });
        }
        while let Some(succeeded) = inflight.next().await {
            if succeeded {
                ok += 1;
            } else {
                failed += 1;
            }
        }

        let elapsed_ms = started.elapsed().as_millis() as u64;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.stats.prime_ok.store(ok as u64, Ordering::Relaxed);
        self.stats
            .prime_failed
            .store(failed as u64, Ordering::Relaxed);
        self.stats
            .prime_elapsed_ms
            .store(elapsed_ms, Ordering::Relaxed);
        self.stats
            .last_primed_unix
            .store(now_unix, Ordering::Relaxed);
        self.stats.primed.store(true, Ordering::Release);

        (ok, ok + failed, elapsed_ms)
    }

    /// Warm the recursor's root and common TLD nameserver caches (best-effort, errors ignored).
    pub async fn prime(&self) {
        let (ok, total, elapsed_ms) = self.run_prime_pass(PRIME_TIMEOUT).await;
        tracing::debug!(
            ok,
            failed = total.saturating_sub(ok),
            elapsed_ms,
            "recursive resolver priming finished"
        );
    }

    /// Re-warm the recursor's root and common TLD nameserver caches and increment `reprime_count`.
    ///
    /// Returns `(ok, total, elapsed_ms)`.
    pub async fn reprime(&self) -> (usize, usize, u64) {
        self.reprime_with_timeout(PRIME_TIMEOUT).await
    }

    async fn reprime_with_timeout(&self, timeout: Duration) -> (usize, usize, u64) {
        let (ok, total, elapsed_ms) = self.run_prime_pass(timeout).await;
        let count = self.stats.reprime_count.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::debug!(
            ok,
            failed = total.saturating_sub(ok),
            elapsed_ms,
            reprime_count = count,
            "recursive resolver re-priming finished"
        );
        (ok, total, elapsed_ms)
    }

    /// Execute an iterative recursive lookup bounded by `timeout`.
    ///
    /// Returns a standard `Message` with `AD=1` ONLY when cryptographically validated (and
    /// `SERVFAIL` on bogus DNSSEC unless `cd == true`).
    pub async fn query(
        &self,
        q: &Query,
        dnssec_ok: bool,
        cd: bool,
        timeout: Duration,
    ) -> Result<Message> {
        if let Some(limiter) = &self.outbound_limiter
            && !limiter.try_acquire()
        {
            RECURSIVE.rate_limited.fetch_add(1, Ordering::Relaxed);
            self.stats
                .outbound_rate_limited
                .fetch_add(1, Ordering::Relaxed);
            return Err(anyhow!(
                "recursive outbound QPS limit ({}) exceeded",
                limiter.max_qps()
            ));
        }
        self.query_inner(q, dnssec_ok, cd, timeout, true).await
    }

    async fn query_inner(
        &self,
        q: &Query,
        dnssec_ok: bool,
        cd: bool,
        timeout: Duration,
        record_stats: bool,
    ) -> Result<Message> {
        if record_stats {
            self.stats.queries_total.fetch_add(1, Ordering::Relaxed);
        }

        let query: std::borrow::Cow<'_, Query> = if q.name.is_fqdn() {
            std::borrow::Cow::Borrowed(q)
        } else {
            let mut owned = q.clone();
            owned.name.set_fqdn(true);
            std::borrow::Cow::Owned(owned)
        };

        let rec = if self.dnssec && cd {
            self.unchecked.as_ref().unwrap_or(&self.primary)
        } else {
            &self.primary
        };

        let deadline = Instant::now() + timeout;
        let res = match tokio::time::timeout(
            timeout,
            rec.resolve(query.as_ref().clone(), Instant::now(), dnssec_ok),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                if record_stats {
                    RECURSIVE.timeout.fetch_add(1, Ordering::Relaxed);
                    self.stats.timeouts.fetch_add(1, Ordering::Relaxed);
                }
                return Err(anyhow!(
                    "recursive query timed out after {} ms",
                    timeout.as_millis()
                ));
            }
        };

        self.finish_resolution(query, res, dnssec_ok, cd, deadline, record_stats)
            .await
    }

    // Classify Hickory's typed results here, before errors become trace text.
    // Count only terminal validation failures, after all permitted retries.
    async fn finish_resolution(
        &self,
        query: std::borrow::Cow<'_, Query>,
        res: Result<Message, RecursorError>,
        dnssec_ok: bool,
        cd: bool,
        deadline: Instant,
        record_stats: bool,
    ) -> Result<Message> {
        let validating = self.dnssec && !cd;
        let rec = &self.primary;
        match res {
            Ok(msg) => {
                let original_rcode = msg.metadata.response_code;
                let out = finalize_positive(&query, msg, validating, cd);
                if validating && out.metadata.response_code == ResponseCode::ServFail {
                    if let Some(unchecked) = &self.unchecked
                        && let Some(fallback) = retry_if_provably_insecure(
                            rec, unchecked, &query, dnssec_ok, cd, deadline,
                        )
                        .await
                    {
                        if record_stats {
                            record_error_rcode(&fallback);
                            self.stats
                                .dnssec_ds_fallback
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        return Ok(fallback);
                    }
                    if record_stats {
                        self.record_bogus(original_rcode == ResponseCode::ServFail);
                    }
                    return Ok(out);
                }
                if record_stats {
                    self.record_answer_outcome(&out);
                }
                Ok(out)
            }
            Err(RecursorError::Negative(auth)) => {
                let rcode = if auth.is_nx_domain() {
                    ResponseCode::NXDomain
                } else {
                    ResponseCode::NoError
                };
                let out = build_negative_response(
                    &query,
                    rcode,
                    auth.soa.map(|s| s.into_record_of_rdata()),
                    auth.authorities.as_deref(),
                    validating,
                    dnssec_ok,
                    cd,
                );
                if validating && out.metadata.response_code == ResponseCode::ServFail {
                    if let Some(unchecked) = &self.unchecked
                        && let Some(fallback) = retry_if_provably_insecure(
                            rec, unchecked, &query, dnssec_ok, cd, deadline,
                        )
                        .await
                    {
                        if record_stats {
                            record_error_rcode(&fallback);
                            self.stats
                                .dnssec_ds_fallback
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        return Ok(fallback);
                    }
                    if record_stats {
                        self.record_bogus(false);
                    }
                    return Ok(out);
                }
                if record_stats {
                    self.record_answer_outcome(&out);
                }
                Ok(out)
            }
            Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(nr)))) => {
                let out = build_negative_response(
                    &query,
                    nr.response_code,
                    nr.soa.map(|s| s.into_record_of_rdata()),
                    nr.authorities.as_deref(),
                    validating,
                    dnssec_ok,
                    cd,
                );
                if validating && out.metadata.response_code == ResponseCode::ServFail {
                    if let Some(unchecked) = &self.unchecked
                        && let Some(fallback) = retry_if_provably_insecure(
                            rec, unchecked, &query, dnssec_ok, cd, deadline,
                        )
                        .await
                    {
                        if record_stats {
                            record_error_rcode(&fallback);
                            self.stats
                                .dnssec_ds_fallback
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        return Ok(fallback);
                    }
                    if record_stats {
                        self.record_bogus(nr.response_code == ResponseCode::ServFail);
                    }
                    return Ok(out);
                }
                if record_stats {
                    self.record_answer_outcome(&out);
                }
                Ok(out)
            }
            Err(RecursorError::Net(NetError::Dns(DnsError::Nsec {
                response, proof, ..
            }))) => {
                if validating && proof.is_bogus() {
                    if query.query_type != RecordType::CNAME
                        && has_foreign_soa(&response.authorities, &query.name)
                        && let Some(msg) =
                            resolve_cross_zone_cname_negative(rec, &query, dnssec_ok, cd, deadline)
                                .await
                    {
                        if record_stats {
                            self.stats.cname_revalidated.fetch_add(1, Ordering::Relaxed);
                            self.record_answer_outcome(&msg);
                        }
                        return Ok(msg);
                    }
                    if let Some(unchecked) = &self.unchecked
                        && let Some(fallback) = retry_if_provably_insecure(
                            rec, unchecked, &query, dnssec_ok, cd, deadline,
                        )
                        .await
                    {
                        if record_stats {
                            record_error_rcode(&fallback);
                            self.stats
                                .dnssec_ds_fallback
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        return Ok(fallback);
                    }
                    if record_stats {
                        self.record_bogus(false);
                    }
                    return Ok(empty_response(&query, ResponseCode::ServFail, cd));
                }
                let mut msg = response.into_message();
                if msg.queries.is_empty() {
                    msg.add_query(query.into_owned());
                }
                msg.metadata.authoritative = false;
                msg.metadata.recursion_available = true;
                msg.metadata.checking_disabled = cd;
                msg.metadata.authentic_data = validating && proof.is_secure();
                if !dnssec_ok {
                    strip_dnssec_records(&mut msg.authorities);
                }
                if record_stats {
                    self.record_answer_outcome(&msg);
                }
                Ok(msg)
            }
            Err(RecursorError::Net(NetError::Dns(DnsError::DnssecBogus))) => {
                if validating
                    && let Some(unchecked) = &self.unchecked
                    && let Some(fallback) =
                        retry_if_provably_insecure(rec, unchecked, &query, dnssec_ok, cd, deadline)
                            .await
                {
                    if record_stats {
                        record_error_rcode(&fallback);
                        self.stats
                            .dnssec_ds_fallback
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(fallback);
                }
                if record_stats {
                    self.record_bogus(false);
                }
                Ok(empty_response(&query, ResponseCode::ServFail, cd))
            }
            Err(RecursorError::Net(NetError::Dns(DnsError::ResponseCode(rc))))
                if rc != ResponseCode::ServFail =>
            {
                let out = empty_response(&query, rc, cd);
                if record_stats {
                    self.record_answer_outcome(&out);
                }
                Ok(out)
            }
            Err(e) => {
                if record_stats {
                    self.stats.errors.fetch_add(1, Ordering::Relaxed);
                    let counter = match &e {
                        RecursorError::Timeout | RecursorError::Net(NetError::Timeout) => {
                            &RECURSIVE.timeout
                        }
                        RecursorError::Io(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                            &RECURSIVE.timeout
                        }
                        RecursorError::Net(NetError::Io(e))
                            if e.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            &RECURSIVE.timeout
                        }
                        RecursorError::QueryBudgetExceeded
                        | RecursorError::RecursionLimitExceeded { .. }
                        | RecursorError::MaxRecordLimitExceeded { .. } => &RECURSIVE.limit,
                        RecursorError::Net(NetError::Dns(DnsError::ResponseCode(_))) => {
                            &RECURSIVE.rcode
                        }
                        RecursorError::Net(_) | RecursorError::Io(_) => &RECURSIVE.transport,
                        _ => &RECURSIVE.other,
                    };
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                Err(anyhow!("recursive resolution failed: {e}"))
            }
        }
    }

    fn record_bogus(&self, already_servfail: bool) {
        self.stats.dnssec_bogus.fetch_add(1, Ordering::Relaxed);
        // Preserve the existing bogus stat, but distinguish wire SERVFAILs
        // from SERVFAILs generated by the validator in diagnostics.
        if already_servfail {
            RECURSIVE.rcode.fetch_add(1, Ordering::Relaxed);
        } else {
            RECURSIVE.validation.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn record_error_rcode(msg: &Message) {
    if !matches!(
        msg.metadata.response_code,
        ResponseCode::NoError | ResponseCode::NXDomain
    ) {
        RECURSIVE.rcode.fetch_add(1, Ordering::Relaxed);
    }
}

/// Maximum number of ancestor labels checked during the provably-insecure `DS` fallback.
const MAX_DS_ANCESTOR_CHECKS: usize = 10;

/// Classification of a validating `DS` lookup for a candidate ancestor zone cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DsCheck {
    /// A `DS` RRset exists at this ancestor, so the delegation is signed (or bogus).
    /// Stop walking immediately and preserve `SERVFAIL`.
    Present,
    /// A cryptographically `Secure` (`AD=1`) NODATA proof from a signed parent zone proves
    /// per RFC 4035 / RFC 6840 §4.4 that this ancestor is an unsigned (provably insecure)
    /// delegation.
    ProvablyInsecure,
    /// Neither a `DS` record nor a cryptographically `Secure` insecure-delegation proof was
    /// obtained (e.g. `Bogus`, `Insecure`, `NXDomain`, non-delegation NODATA inside a signed
    /// zone, or lookup error). Continue walking to parent ancestors.
    Inconclusive,
}

/// Candidate ancestor names to probe for a `DS` proof, from `qname` up to 2-label names
/// (stopping before TLD and root), capped at [`MAX_DS_ANCESTOR_CHECKS`] names.
fn ds_check_ancestors(qname: &Name) -> Vec<Name> {
    let mut cur = qname.clone();
    if !cur.is_fqdn() {
        cur.set_fqdn(true);
    }
    let mut out = Vec::new();
    while cur.num_labels() >= 2 && out.len() < MAX_DS_ANCESTOR_CHECKS {
        out.push(cur.clone());
        cur = cur.base_name();
    }
    out
}

/// Encode `bytes` in RFC 4648 base32hex without padding (`BASE32_DNSSEC`, RFC 5155).
fn base32hex_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

/// Maximum NSEC3 hash iterations accepted per RFC 9276 §3.2.
const MAX_NSEC3_ITERATIONS: u16 = 150;

fn hash_name_to_nsec3_label(
    alg: Nsec3HashAlgorithm,
    salt: &[u8],
    iterations: u16,
    name: &Name,
) -> Result<Label> {
    if iterations > MAX_NSEC3_ITERATIONS {
        bail!("NSEC3 iteration count {iterations} exceeds RFC 9276 limit {MAX_NSEC3_ITERATIONS}");
    }
    let digest = alg
        .hash(salt, name, iterations)
        .map_err(|e| anyhow!("hashing NSEC3 owner {name}: {e}"))?;
    let encoded = base32hex_encode(digest.as_ref());
    Label::from_ascii(&encoded).map_err(|e| anyhow!("building NSEC3 label: {e}"))
}

fn nsec3_record_covers(record: &Record, nsec3: &NSEC3, target_label: &Label) -> bool {
    let Some(owner_bytes) = record.name.iter().next() else {
        return false;
    };
    let Ok(owner_label) = Label::from_raw_bytes(owner_bytes) else {
        return false;
    };
    let Some(next_label) = nsec3.next_hashed_owner_name_base32() else {
        return false;
    };
    if owner_label == *target_label {
        return false;
    }
    if owner_label < *next_label {
        owner_label < *target_label && *target_label < *next_label
    } else {
        *target_label > owner_label || *target_label < *next_label
    }
}

/// True when a `NOERROR` NODATA response to `DS` for `ancestor` carries a cryptographically
/// `Secure` (`Proof::Secure`) RFC 4035 / RFC 6840 §4.4 proof that `ancestor` is an unsigned
/// delegation from a signed parent zone (and not a non-delegation owner name inside a signed
/// zone).
fn has_secure_insecure_delegation_proof(
    ancestor: &Name,
    soa: Option<&Record>,
    authorities: &[Record],
) -> bool {
    let mut auths: Vec<&Record> =
        Vec::with_capacity(authorities.len() + usize::from(soa.is_some()));
    let has_soa_in_auth = authorities
        .iter()
        .any(|r| r.record_type() == RecordType::SOA);
    if let Some(s) = soa
        && !has_soa_in_auth
    {
        auths.push(s);
    }
    auths.extend(authorities.iter());

    if auths.is_empty() || !auths.iter().all(|r| r.proof.is_secure()) {
        return false;
    }

    // Any SOA present must belong to a strict parent zone of `ancestor`.
    for r in &auths {
        if r.record_type() == RecordType::SOA && (r.name == *ancestor || !r.name.zone_of(ancestor))
        {
            return false;
        }
    }

    // Case 1 (RFC 6840 §4.4): matching NSEC at `ancestor` with NS set and DS/SOA unset.
    if auths.iter().any(|r| {
        let RData::DNSSEC(DNSSECRData::NSEC(nsec)) = &r.data else {
            return false;
        };
        r.name == *ancestor
            && nsec.type_set().contains(RecordType::NS)
            && !nsec.type_set().contains(RecordType::DS)
            && !nsec.type_set().contains(RecordType::SOA)
    }) {
        return true;
    }

    // Cases 2 & 3 (RFC 6840 §4.4 / RFC 5155): NSEC3 records from a strict parent zone.
    let nsec3s: Vec<(&Record, &NSEC3)> = auths
        .iter()
        .filter_map(|r| {
            let RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) = &r.data else {
                return None;
            };
            let zone = r.name.base_name();
            if zone == *ancestor || !zone.zone_of(ancestor) {
                return None;
            }
            Some((*r, nsec3))
        })
        .collect();

    if nsec3s.is_empty() {
        return false;
    }

    let first_nsec3 = nsec3s[0].1;
    let alg = first_nsec3.hash_algorithm();
    let salt = first_nsec3.salt();
    let iterations = first_nsec3.iterations();
    let parent_zone = nsec3s[0].0.name.base_name();
    if iterations > MAX_NSEC3_ITERATIONS {
        tracing::debug!(
            zone = %parent_zone,
            iterations,
            limit = MAX_NSEC3_ITERATIONS,
            "rejecting NSEC3 proof with excessive iteration count"
        );
        return false;
    }
    if nsec3s.iter().any(|(r, n)| {
        n.hash_algorithm() != alg
            || n.salt() != salt
            || n.iterations() != iterations
            || r.name.base_name() != parent_zone
    }) {
        return false;
    }

    // If an NSEC3 record directly matches `ancestor`, it proves an insecure delegation iff NS is
    // set and DS/SOA are unset. A non-delegation host inside a signed opt-out zone matches here
    // without NS and is rejected so it can never be downgraded.
    let Ok(ancestor_label) = hash_name_to_nsec3_label(alg, salt, iterations, ancestor) else {
        return false;
    };
    if let Some((_, matched)) = nsec3s.iter().find(|(r, _)| {
        r.name
            .iter()
            .next()
            .and_then(|l| Label::from_raw_bytes(l).ok())
            .is_some_and(|l| l == ancestor_label)
    }) {
        let ts = matched.type_set();
        return ts.contains(RecordType::NS)
            && !ts.contains(RecordType::DS)
            && !ts.contains(RecordType::SOA);
    }

    // Otherwise check for a covering opt-out NSEC3 for `ancestor` or a next-closer ancestor
    // strictly below `parent_zone` (RFC 5155 §8.6).
    let mut candidate = ancestor.clone();
    while candidate != parent_zone && parent_zone.zone_of(&candidate) {
        let Ok(target_label) = hash_name_to_nsec3_label(alg, salt, iterations, &candidate) else {
            return false;
        };
        if nsec3s
            .iter()
            .any(|(r, n)| n.opt_out() && nsec3_record_covers(r, n, &target_label))
        {
            return true;
        }
        candidate = candidate.base_name();
    }

    false
}

/// Classify the validating `Recursor::resolve` result of a `DS` probe for `ancestor`.
fn classify_ds_result(
    ancestor: &Name,
    res: &std::result::Result<Message, RecursorError>,
) -> DsCheck {
    match res {
        Ok(msg) => {
            if msg
                .answers
                .iter()
                .any(|r| r.record_type() == RecordType::DS)
            {
                DsCheck::Present
            } else if msg.metadata.response_code == ResponseCode::NoError
                && msg.answers.is_empty()
                && has_secure_insecure_delegation_proof(ancestor, None, &msg.authorities)
            {
                DsCheck::ProvablyInsecure
            } else {
                DsCheck::Inconclusive
            }
        }
        Err(RecursorError::Negative(auth)) => {
            if auth.is_nx_domain() {
                return DsCheck::Inconclusive;
            }
            let soa = auth.soa.as_ref().map(|s| s.clone().into_record_of_rdata());
            let auths = auth.authorities.as_deref().unwrap_or(&[]);
            if has_secure_insecure_delegation_proof(ancestor, soa.as_ref(), auths) {
                DsCheck::ProvablyInsecure
            } else {
                DsCheck::Inconclusive
            }
        }
        Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(nr)))) => {
            if nr.response_code != ResponseCode::NoError {
                return DsCheck::Inconclusive;
            }
            let soa = nr.soa.as_ref().map(|s| s.clone().into_record_of_rdata());
            let auths = nr.authorities.as_deref().unwrap_or(&[]);
            if has_secure_insecure_delegation_proof(ancestor, soa.as_ref(), auths) {
                DsCheck::ProvablyInsecure
            } else {
                DsCheck::Inconclusive
            }
        }
        Err(RecursorError::Net(NetError::Dns(DnsError::Nsec {
            response, proof, ..
        }))) => {
            if proof.is_secure()
                && response.metadata.response_code == ResponseCode::NoError
                && response.answers.is_empty()
                && has_secure_insecure_delegation_proof(ancestor, None, &response.authorities)
            {
                DsCheck::ProvablyInsecure
            } else {
                DsCheck::Inconclusive
            }
        }
        Err(_) => DsCheck::Inconclusive,
    }
}

fn format_unchecked_result(
    query: &Query,
    res: std::result::Result<Message, RecursorError>,
    dnssec_ok: bool,
    cd: bool,
) -> Option<Message> {
    match res {
        Ok(msg) => Some(finalize_positive(query, msg, false, cd)),
        Err(RecursorError::Negative(auth)) => {
            let rcode = if auth.is_nx_domain() {
                ResponseCode::NXDomain
            } else {
                ResponseCode::NoError
            };
            Some(build_negative_response(
                query,
                rcode,
                auth.soa.map(|s| s.into_record_of_rdata()),
                auth.authorities.as_deref(),
                false,
                dnssec_ok,
                cd,
            ))
        }
        Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(nr)))) => {
            Some(build_negative_response(
                query,
                nr.response_code,
                nr.soa.map(|s| s.into_record_of_rdata()),
                nr.authorities.as_deref(),
                false,
                dnssec_ok,
                cd,
            ))
        }
        Err(RecursorError::Net(NetError::Dns(DnsError::Nsec { response, .. }))) => {
            let mut msg = response.into_message();
            if msg.queries.is_empty() {
                msg.add_query(query.clone());
            }
            msg.metadata.authoritative = false;
            msg.metadata.recursion_available = true;
            msg.metadata.checking_disabled = cd;
            msg.metadata.authentic_data = false;
            if !dnssec_ok {
                strip_dnssec_records(&mut msg.authorities);
            }
            Some(msg)
        }
        Err(RecursorError::Net(NetError::Dns(DnsError::ResponseCode(rc))))
            if rc != ResponseCode::ServFail =>
        {
            Some(empty_response(query, rc, cd))
        }
        Err(_) => None,
    }
}

/// Work around `hickory-net 0.26.4`'s `find_ds_records` walking past an unsigned zone whose
/// authoritative server omits apex `NS` records (returning NODATA + child SOA for `zone NS`).
///
/// When strict DNSSEC validation produces `Bogus`/`SERVFAIL`, walk ancestor names from
/// `query.name` up to 2-label names (stopping before TLD and root) and query the strictly
/// validating recursor (`rec`) for `DS`:
/// - If any ancestor returns an actual `DS` record, stop immediately and return `None` so
///   `SERVFAIL` is preserved.
/// - If an ancestor returns a cryptographically `Secure` (`AD=1`) NODATA proof from a signed
///   parent zone proving an insecure delegation (RFC 4035 / RFC 6840 §4.4), retry `query`
///   through `unchecked` (`validating = false`, `AD = 0`) within the remaining `deadline`.
/// - Otherwise return `None` so `SERVFAIL` is preserved.
async fn retry_if_provably_insecure(
    rec: &Recursor<TokioRuntimeProvider>,
    unchecked: &Recursor<TokioRuntimeProvider>,
    query: &Query,
    dnssec_ok: bool,
    cd: bool,
    deadline: Instant,
) -> Option<Message> {
    let mut provably_insecure = false;

    for ancestor in ds_check_ancestors(&query.name) {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        let ds_query = Query::query(ancestor.clone(), RecordType::DS);
        let Ok(res) = tokio::time::timeout(rem, rec.resolve(ds_query, Instant::now(), true)).await
        else {
            return None;
        };

        match classify_ds_result(&ancestor, &res) {
            DsCheck::Present => return None,
            DsCheck::ProvablyInsecure => {
                tracing::debug!(
                    qname = %query.name,
                    qtype = %query.query_type,
                    zone = %ancestor,
                    "DS non-existence cryptographically proven by signed parent; retrying via unchecked recursor"
                );
                provably_insecure = true;
                break;
            }
            DsCheck::Inconclusive => continue,
        }
    }

    if !provably_insecure {
        return None;
    }

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return None;
    }
    let res = tokio::time::timeout(
        rem,
        unchecked.resolve(query.clone(), Instant::now(), dnssec_ok),
    )
    .await
    .ok()?;

    format_unchecked_result(query, res, dnssec_ok, cd)
}

/// True when `authorities` has a SOA whose owner is NOT an ancestor of `qname`.
///
/// `hickory-net 0.26.4` checks NSEC/NSEC3 negative proofs against the original query name
/// rather than the CNAME target, causing valid signed cross-zone CDN NODATA/NXDOMAIN replies
/// (e.g. `foo.example.com -> foo.cdn.cloudflare.net`) to fail with
/// `"SOA record is for the wrong zone"`.
fn has_foreign_soa(authorities: &[Record], qname: &Name) -> bool {
    authorities
        .iter()
        .any(|r| r.record_type() == RecordType::SOA && !r.name.zone_of(qname))
}

/// Re-validate a cross-zone CNAME negative response by resolving the CNAME chain and then
/// resolving the target directly through the validating recursor (preserving strict DNSSEC).
async fn resolve_cross_zone_cname_negative(
    rec: &Recursor<TokioRuntimeProvider>,
    query: &Query,
    dnssec_ok: bool,
    cd: bool,
    deadline: Instant,
) -> Option<Message> {
    const MAX_HOPS: usize = 8;
    let mut cur = query.name.clone();
    let mut seen = vec![cur.clone()];
    let mut cname_records: Vec<Record> = Vec::new();
    let mut all_cnames_secure = true;

    for _ in 0..MAX_HOPS {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        let cquery = Query::query(cur.clone(), RecordType::CNAME);
        let Ok(Ok(cmsg)) =
            tokio::time::timeout(rem, rec.resolve(cquery, Instant::now(), dnssec_ok)).await
        else {
            break;
        };
        if cmsg.answers.iter().any(|r| r.proof.is_bogus()) {
            return None;
        }
        let mut advanced = false;
        // Follow any CNAME chain contained in this single response.
        loop {
            let next_target = cmsg.answers.iter().find_map(|r| {
                if r.name == cur
                    && let hickory_proto::rr::RData::CNAME(ref cname) = r.data
                {
                    return Some((r.clone(), cname.0.clone()));
                }
                None
            });
            let Some((rec_row, mut target)) = next_target else {
                break;
            };
            if !target.is_fqdn() {
                target.set_fqdn(true);
            }
            all_cnames_secure &= rec_row.proof.is_secure();
            cname_records.push(rec_row);
            if dnssec_ok {
                for r in &cmsg.answers {
                    if r.name == cur && r.record_type() == RecordType::RRSIG {
                        cname_records.push(r.clone());
                    }
                }
            }
            if seen.contains(&target) {
                return None;
            }
            seen.push(target.clone());
            cur = target;
            advanced = true;
            if seen.len() > MAX_HOPS {
                break;
            }
        }
        if !advanced {
            break;
        }
    }

    if cur == query.name {
        return None;
    }

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return None;
    }
    let target_query = Query::query(cur, query.query_type);
    let res = tokio::time::timeout(
        rem,
        rec.resolve(target_query.clone(), Instant::now(), dnssec_ok),
    )
    .await
    .ok()?;

    let mut msg = match res {
        Ok(m) => finalize_positive(&target_query, m, true, cd),
        Err(RecursorError::Negative(auth)) => {
            let rcode = if auth.is_nx_domain() {
                ResponseCode::NXDomain
            } else {
                ResponseCode::NoError
            };
            build_negative_response(
                &target_query,
                rcode,
                auth.soa.map(|s| s.into_record_of_rdata()),
                auth.authorities.as_deref(),
                true,
                dnssec_ok,
                cd,
            )
        }
        Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(nr)))) => {
            build_negative_response(
                &target_query,
                nr.response_code,
                nr.soa.map(|s| s.into_record_of_rdata()),
                nr.authorities.as_deref(),
                true,
                dnssec_ok,
                cd,
            )
        }
        Err(RecursorError::Net(NetError::Dns(DnsError::Nsec {
            response, proof, ..
        }))) => {
            if proof.is_bogus() {
                return None;
            }
            let mut m = response.into_message();
            m.metadata.authoritative = false;
            m.metadata.recursion_available = true;
            m.metadata.checking_disabled = cd;
            m.metadata.authentic_data = proof.is_secure();
            if !dnssec_ok {
                strip_dnssec_records(&mut m.authorities);
            }
            m
        }
        Err(_) => return None,
    };

    if msg.metadata.response_code == ResponseCode::ServFail {
        return None;
    }
    if !dnssec_ok {
        strip_dnssec_records(&mut cname_records);
    }
    cname_records.append(&mut msg.answers);
    msg.answers = cname_records;
    msg.queries = vec![query.clone()];
    msg.metadata.authentic_data = msg.metadata.authentic_data && all_cnames_secure;
    Some(msg)
}

fn empty_response(q: &Query, rcode: ResponseCode, cd: bool) -> Message {
    let mut msg = Message::response(0, OpCode::Query);
    msg.metadata.response_code = rcode;
    msg.metadata.recursion_desired = true;
    msg.metadata.recursion_available = true;
    msg.metadata.checking_disabled = cd;
    msg.metadata.authentic_data = false;
    msg.add_query(q.clone());
    msg
}

fn finalize_positive(q: &Query, mut msg: Message, validating: bool, cd: bool) -> Message {
    if validating {
        let any_bogus = msg
            .answers
            .iter()
            .chain(&msg.authorities)
            .any(|r| r.proof.is_bogus());
        if any_bogus {
            return empty_response(q, ResponseCode::ServFail, cd);
        }
        let verified = if !msg.answers.is_empty() {
            msg.answers.iter().all(|r| r.proof.is_secure())
                && msg.authorities.iter().all(|r| r.proof.is_secure())
        } else {
            !msg.authorities.is_empty() && msg.authorities.iter().all(|r| r.proof.is_secure())
        };
        msg.metadata.authentic_data = verified;
    } else {
        msg.metadata.authentic_data = false;
    }
    if msg.queries.is_empty() {
        msg.add_query(q.clone());
    }
    msg.metadata.authoritative = false;
    msg.metadata.recursion_available = true;
    msg.metadata.checking_disabled = cd;
    msg
}

fn build_negative_response(
    q: &Query,
    rcode: ResponseCode,
    soa: Option<Record>,
    authorities: Option<&[Record]>,
    validating: bool,
    dnssec_ok: bool,
    cd: bool,
) -> Message {
    let mut auths = Vec::new();
    let has_soa_in_auth =
        authorities.is_some_and(|list| list.iter().any(|r| r.record_type() == RecordType::SOA));
    if let Some(soa) = soa
        && !has_soa_in_auth
    {
        auths.push(soa);
    }
    if let Some(list) = authorities {
        auths.extend(list.iter().cloned());
    }

    let authentic_data = if validating {
        if auths.iter().any(|r| r.proof.is_bogus()) {
            return empty_response(q, ResponseCode::ServFail, cd);
        }
        !auths.is_empty() && auths.iter().all(|r| r.proof.is_secure())
    } else {
        false
    };

    if !dnssec_ok {
        strip_dnssec_records(&mut auths);
    }

    let mut msg = empty_response(q, rcode, cd);
    msg.metadata.authentic_data = authentic_data;
    msg.authorities = auths;
    msg
}

fn strip_dnssec_records(records: &mut Vec<Record>) {
    records.retain(|r| {
        !matches!(
            r.record_type(),
            RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
        )
    });
}

/// Render Prometheus metrics for the built-in iterative recursive resolver.
pub fn render(out: &mut String, snap: &RecursorSnapshot) {
    use std::fmt::Write as _;

    let head = |o: &mut String, name: &str, kind: &str, help: &str| {
        let _ = writeln!(o, "# HELP {name} {help}\n# TYPE {name} {kind}");
    };

    head(
        out,
        "warren_recursor_queries_total",
        "counter",
        "Total iterative recursive queries executed by the local recursor.",
    );
    let _ = writeln!(out, "warren_recursor_queries_total {}", snap.queries_total);

    head(
        out,
        "warren_recursor_dnssec_total",
        "counter",
        "Local recursor DNSSEC validation outcomes (secure, insecure, bogus, ds_fallback).",
    );
    let _ = writeln!(
        out,
        "warren_recursor_dnssec_total{{outcome=\"secure\"}} {}",
        snap.dnssec_secure
    );
    let _ = writeln!(
        out,
        "warren_recursor_dnssec_total{{outcome=\"insecure\"}} {}",
        snap.dnssec_insecure
    );
    let _ = writeln!(
        out,
        "warren_recursor_dnssec_total{{outcome=\"bogus\"}} {}",
        snap.dnssec_bogus
    );
    let _ = writeln!(
        out,
        "warren_recursor_dnssec_total{{outcome=\"ds_fallback\"}} {}",
        snap.dnssec_ds_fallback
    );

    head(
        out,
        "warren_recursor_cname_revalidated_total",
        "counter",
        "Cross-zone CNAME negative responses recovered by re-validating the target.",
    );
    let _ = writeln!(
        out,
        "warren_recursor_cname_revalidated_total {}",
        snap.cname_revalidated
    );

    head(
        out,
        "warren_recursor_timeouts_total",
        "counter",
        "Iterative recursive queries that timed out.",
    );
    let _ = writeln!(out, "warren_recursor_timeouts_total {}", snap.timeouts);

    head(
        out,
        "warren_recursor_errors_total",
        "counter",
        "Iterative recursive queries that failed with a resolution error.",
    );
    let _ = writeln!(out, "warren_recursor_errors_total {}", snap.errors);

    head(
        out,
        "warren_recursor_primed",
        "gauge",
        "1 after the recursor root and TLD priming pass has completed.",
    );
    let _ = writeln!(out, "warren_recursor_primed {}", u8::from(snap.primed));

    head(
        out,
        "warren_recursor_ipv4_only",
        "gauge",
        "1 when the local recursor is running in IPv4-only mode.",
    );
    let _ = writeln!(
        out,
        "warren_recursor_ipv4_only {}",
        u8::from(snap.ipv4_only_mode != "off")
    );

    head(
        out,
        "warren_recursor_encrypted_nameservers",
        "gauge",
        "Authoritative nameservers tracked for opportunistic encrypted transport (DoT/DoQ).",
    );
    let _ = writeln!(
        out,
        "warren_recursor_encrypted_nameservers {}",
        snap.encrypted_nameservers
    );

    head(
        out,
        "warren_recursor_reprime_total",
        "counter",
        "Total periodic root and TLD re-priming passes completed by the local recursor.",
    );
    let _ = writeln!(out, "warren_recursor_reprime_total {}", snap.reprime_count);

    head(
        out,
        "warren_recursor_outbound_rate_limited_total",
        "counter",
        "Iterative recursive queries rejected by the outbound QPS limiter.",
    );
    let _ = writeln!(
        out,
        "warren_recursor_outbound_rate_limited_total {}",
        snap.outbound_rate_limited
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::dnssec::Proof;
    use hickory_proto::rr::RData;
    use hickory_proto::rr::rdata::A;
    use warren_config::Config;

    #[test]
    fn builtin_root_hints_has_all_13_roots_v4_and_v6() {
        assert_eq!(IANA_ROOT_HINTS.len(), 26);
        let v4 = IANA_ROOT_HINTS.iter().filter(|ip| ip.is_ipv4()).count();
        let v6 = IANA_ROOT_HINTS.iter().filter(|ip| ip.is_ipv6()).count();
        assert_eq!(v4, 13);
        assert_eq!(v6, 13);
    }

    #[test]
    fn parse_bind_root_hints_format() {
        let sample = r#"
; Root hints sample
.                        3600000      NS    A.ROOT-SERVERS.NET.
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4
A.ROOT-SERVERS.NET.      3600000      AAAA  2001:503:ba3e::2:30
B.ROOT-SERVERS.NET.      3600000      IN A  170.247.170.2 ; inline comment
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4
"#;
        let ips = parse_root_hints(sample).unwrap();
        assert_eq!(
            ips,
            vec![
                "198.41.0.4".parse::<IpAddr>().unwrap(),
                "2001:503:ba3e::2:30".parse::<IpAddr>().unwrap(),
                "170.247.170.2".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(parse_root_hints("; only comments\n. 3600 NS a.root.\n").is_err());
    }

    #[test]
    fn construct_recursor_validating_and_non_validating() {
        let cfg_sec = RecursorConfig::default();
        let rec_sec = LocalRecursor::new(&cfg_sec).unwrap();
        assert!(rec_sec.is_validating());
        assert!(rec_sec.primary.is_validating());
        assert!(rec_sec.unchecked.is_some());

        let cfg_plain = RecursorConfig {
            dnssec: false,
            ..RecursorConfig::default()
        };
        let rec_plain = LocalRecursor::new(&cfg_plain).unwrap();
        assert!(!rec_plain.is_validating());
        assert!(!rec_plain.primary.is_validating());
        assert!(rec_plain.unchecked.is_none());
    }

    #[test]
    fn finalize_positive_enforces_ad_and_bogus_servfail() {
        let q = Query::query(Name::from_ascii("example.test.").unwrap(), RecordType::A);

        // Secure proof -> AD=1
        let mut secure_rec = Record::from_rdata(
            q.name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        );
        secure_rec.proof = Proof::Secure;
        let mut msg = Message::response(1, OpCode::Query);
        msg.add_answer(secure_rec);
        let out = finalize_positive(&q, msg.clone(), true, false);
        assert_eq!(out.metadata.response_code, ResponseCode::NoError);
        assert!(out.metadata.authentic_data);

        // Insecure proof -> AD=0, still NOERROR
        msg.answers[0].proof = Proof::Insecure;
        let out_insec = finalize_positive(&q, msg.clone(), true, false);
        assert_eq!(out_insec.metadata.response_code, ResponseCode::NoError);
        assert!(!out_insec.metadata.authentic_data);

        // Bogus proof -> SERVFAIL, AD=0
        msg.answers[0].proof = Proof::Bogus;
        let out_bogus = finalize_positive(&q, msg.clone(), true, false);
        assert_eq!(out_bogus.metadata.response_code, ResponseCode::ServFail);
        assert!(!out_bogus.metadata.authentic_data);
        assert!(out_bogus.answers.is_empty());

        // CD=1 (validating=false) -> passes through with AD=0
        let out_cd = finalize_positive(&q, msg, false, true);
        assert_eq!(out_cd.metadata.response_code, ResponseCode::NoError);
        assert!(!out_cd.metadata.authentic_data);
        assert!(out_cd.metadata.checking_disabled);
        assert_eq!(out_cd.answers.len(), 1);
    }

    #[test]
    fn ipv4_only_filters_ipv6_roots_and_denies_v6_servers() {
        let cfg = RecursorConfig {
            ipv4_only: true,
            ..RecursorConfig::default()
        };
        let (roots_v4, opts_v4) = build_recursor_options(&IANA_ROOT_HINTS, &cfg, false, true);
        assert_eq!(roots_v4.len(), 13);
        assert!(roots_v4.iter().all(IpAddr::is_ipv4));
        let v6_any = "::/0".parse().unwrap();
        assert!(opts_v4.deny_server.contains(&v6_any));
        assert_eq!(opts_v4.ns_cache_size, 4096);
        assert_eq!(opts_v4.response_cache_size, 65536);

        // Dual-stack mode keeps all 26 root hints and does not deny ::/0.
        let (roots_dual, opts_dual) = build_recursor_options(&IANA_ROOT_HINTS, &cfg, false, false);
        assert_eq!(roots_dual.len(), 26);
        assert!(!opts_dual.deny_server.contains(&v6_any));

        // Explicit IPv6-only root hints are preserved rather than resulting in an empty list.
        let v6_only = [IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0503, 0xba3e, 0, 0, 0, 0x0002, 0x0030,
        ))];
        let (roots_kept, opts_kept) = build_recursor_options(&v6_only, &cfg, false, true);
        assert_eq!(roots_kept, v6_only);
        assert!(opts_kept.deny_server.contains(&v6_any));

        // Constructing LocalRecursor with ipv4_only succeeds.
        assert!(LocalRecursor::with_roots(&IANA_ROOT_HINTS, &cfg, false).is_ok());
    }

    #[test]
    fn recursor_config_defaults_and_validation() {
        let def = RecursorConfig::default();
        assert!(def.dnssec);
        assert_eq!(def.ns_cache_size, 4096);
        assert_eq!(def.record_cache_size, 65536);
        assert_eq!(def.validation_cache_size, 8192);
        assert_eq!(def.max_recursion_depth, 24);
        assert!(!def.ipv4_only);
        assert!(def.prime);
        assert!(def.root_hints_file.is_none());

        let parsed = Config::from_jsonc(
            r#"{"upstream": {"mode": "recursive", "servers": []}}"#,
            "defaults.jsonc",
        )
        .unwrap();
        assert_eq!(parsed.upstream.recursor, def);

        let custom = Config::from_jsonc(
            r#"{
              "upstream": {
                "mode": "recursive",
                "servers": [],
                "recursor": {
                  "dnssec": true,
                  "ns_cache_size": 2048,
                  "record_cache_size": 16384,
                  "validation_cache_size": 4096,
                  "max_recursion_depth": 16,
                  "ipv4_only": true,
                  "prime": false
                }
              }
            }"#,
            "custom.jsonc",
        )
        .unwrap();
        assert_eq!(custom.upstream.recursor.ns_cache_size, 2048);
        assert_eq!(custom.upstream.recursor.record_cache_size, 16384);
        assert_eq!(custom.upstream.recursor.validation_cache_size, 4096);
        assert!(custom.upstream.recursor.ipv4_only);
        assert!(!custom.upstream.recursor.prime);

        for bad in [
            r#"{"upstream": {"mode": "recursive", "servers": [], "recursor": {"ns_cache_size": 0}}}"#,
            r#"{"upstream": {"mode": "recursive", "servers": [], "recursor": {"record_cache_size": 0}}}"#,
            r#"{"upstream": {"mode": "recursive", "servers": [], "recursor": {"validation_cache_size": 0}}}"#,
            r#"{"upstream": {"mode": "recursive", "servers": [], "recursor": {"max_recursion_depth": 0}}}"#,
        ] {
            assert!(
                Config::from_jsonc(bad, "bad.jsonc").is_err(),
                "expected validation failure for {bad}"
            );
        }
    }

    #[test]
    fn foreign_soa_and_relaxed_qname_minimization() {
        let (_, opts) =
            build_recursor_options(&IANA_ROOT_HINTS, &RecursorConfig::default(), false, false);
        assert_eq!(opts.qname_minimization, QNameMinimization::Relaxed);

        let soa_data = RData::SOA(hickory_proto::rr::rdata::SOA::new(
            Name::from_ascii("ns1.cloudflare.net.").unwrap(),
            Name::from_ascii("dns.cloudflare.com.").unwrap(),
            1,
            3600,
            600,
            86400,
            300,
        ));
        let cf_soa = Record::from_rdata(
            Name::from_ascii("cloudflare.net.").unwrap(),
            300,
            soa_data.clone(),
        );
        let same_soa = Record::from_rdata(
            Name::from_ascii("clickhouse.cloud.").unwrap(),
            300,
            soa_data,
        );

        let qname = Name::from_ascii("auth.clickhouse.cloud.").unwrap();
        assert!(has_foreign_soa(&[cf_soa], &qname));
        assert!(!has_foreign_soa(&[same_soa], &qname));
    }

    #[test]
    fn ds_check_ancestors_walks_to_two_labels_and_caps_depth() {
        assert!(ds_check_ancestors(&Name::root()).is_empty());
        assert!(ds_check_ancestors(&Name::from_ascii("example.").unwrap()).is_empty());

        let two = Name::from_ascii("unsigned.example.").unwrap();
        assert_eq!(ds_check_ancestors(&two), vec![two.clone()]);

        // Non-FQDN input is normalized to FQDN.
        let non_fqdn = Name::from_ascii("sub.unsigned.example").unwrap();
        assert_eq!(
            ds_check_ancestors(&non_fqdn),
            vec![
                Name::from_ascii("sub.unsigned.example.").unwrap(),
                Name::from_ascii("unsigned.example.").unwrap(),
            ]
        );

        // Deep names are bounded by MAX_DS_ANCESTOR_CHECKS.
        let deep =
            Name::from_ascii("l1.l2.l3.l4.l5.l6.l7.l8.l9.l10.l11.unsigned.example.").unwrap();
        let ancestors = ds_check_ancestors(&deep);
        assert_eq!(ancestors.len(), MAX_DS_ANCESTOR_CHECKS);
        assert_eq!(ancestors[0], deep);
        assert!(ancestors.iter().all(|n| n.num_labels() >= 2));
    }

    #[test]
    fn base32hex_matches_rfc5155_vector() {
        // RFC 5155 Appendix A: H("example.", salt=0xaabbccdd, iterations=12)
        let name = Name::from_ascii("example.").unwrap();
        let label = hash_name_to_nsec3_label(
            Nsec3HashAlgorithm::SHA1,
            &[0xaa, 0xbb, 0xcc, 0xdd],
            12,
            &name,
        )
        .unwrap();
        assert_eq!(
            label,
            Label::from_ascii("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom").unwrap()
        );
    }

    #[test]
    fn nsec3_excessive_iterations_rejected_without_hashing() {
        use hickory_resolver::net::NoRecords;

        let zone = Name::from_ascii("high-iter.example.").unwrap();
        let parent = Name::from_ascii("example.").unwrap();

        // Exactly at the RFC 9276 cap (150) is allowed; above it is rejected immediately.
        assert!(
            hash_name_to_nsec3_label(Nsec3HashAlgorithm::SHA1, &[], MAX_NSEC3_ITERATIONS, &zone)
                .is_ok()
        );
        assert!(
            hash_name_to_nsec3_label(
                Nsec3HashAlgorithm::SHA1,
                &[],
                MAX_NSEC3_ITERATIONS + 1,
                &zone
            )
            .is_err()
        );

        let t0 = Instant::now();
        assert!(hash_name_to_nsec3_label(Nsec3HashAlgorithm::SHA1, &[], u16::MAX, &zone).is_err());

        // Construct a Secure opt-out NSEC3 with iterations = 65535 covering the entire hash space.
        let owner_name =
            Name::from_ascii(format!("00000000000000000000000000000000.{parent}")).unwrap();
        let mut nsec3_rec = Record::from_rdata(
            owner_name,
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(
                NSEC3::try_new(
                    Nsec3HashAlgorithm::SHA1,
                    true,
                    u16::MAX,
                    vec![],
                    vec![0xff; 20],
                    std::iter::empty(),
                )
                .unwrap(),
            )),
        );
        nsec3_rec.proof = Proof::Secure;
        let ds_query = Query::query(zone.clone(), RecordType::DS);
        let mut nr = NoRecords::new(ds_query, ResponseCode::NoError);
        nr.authorities = Some(vec![nsec3_rec].into());

        let result = classify_ds_result(
            &zone,
            &Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(
                nr,
            )))),
        );
        let elapsed = t0.elapsed();
        assert_eq!(result, DsCheck::Inconclusive);
        assert!(
            elapsed < Duration::from_millis(100),
            "NSEC3 with 65535 iterations should return immediately without hashing, took {elapsed:?}"
        );
    }

    #[test]
    fn classify_ds_result_enforces_secure_insecure_delegation_proof() {
        use hickory_proto::dnssec::rdata::{DS, NSEC};
        use hickory_proto::dnssec::{Algorithm, DigestType};
        use hickory_resolver::net::NoRecords;

        let zone = Name::from_ascii("no-apex-ns.example.").unwrap();
        let parent = Name::from_ascii("example.").unwrap();
        let ds_query = Query::query(zone.clone(), RecordType::DS);

        let make_soa = |owner: &Name, proof: Proof| {
            let mut r = Record::from_rdata(
                owner.clone(),
                300,
                hickory_proto::rr::rdata::SOA::new(
                    Name::from_ascii("ns1.example.").unwrap(),
                    Name::from_ascii("hostmaster.example.").unwrap(),
                    1,
                    3600,
                    600,
                    86400,
                    300,
                ),
            );
            r.proof = proof;
            r
        };

        // 1. Present DS record -> DsCheck::Present (even if Bogus or Insecure; never downgrade).
        for proof in [Proof::Secure, Proof::Bogus, Proof::Insecure] {
            let mut ds_rec = Record::from_rdata(
                zone.clone(),
                300,
                RData::DNSSEC(DNSSECRData::DS(DS::new(
                    12345,
                    Algorithm::ECDSAP256SHA256,
                    DigestType::SHA256,
                    vec![0xab; 32],
                ))),
            );
            ds_rec.proof = proof;
            let mut msg = Message::response(1, OpCode::Query);
            msg.add_answer(ds_rec);
            assert_eq!(classify_ds_result(&zone, &Ok(msg)), DsCheck::Present);
        }

        // 2. Secure NSEC matching `zone` with NS present and DS/SOA absent -> ProvablyInsecure.
        let mut nsec_deleg = Record::from_rdata(
            zone.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("other.example.").unwrap(),
                [RecordType::NS],
            ))),
        );
        nsec_deleg.proof = Proof::Secure;
        let mut nr_nsec = NoRecords::new(ds_query.clone(), ResponseCode::NoError);
        nr_nsec.soa = Some(Box::new(make_soa(&parent, Proof::Secure)));
        nr_nsec.authorities = Some(vec![nsec_deleg.clone()].into());
        assert_eq!(
            classify_ds_result(
                &zone,
                &Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(
                    nr_nsec
                ))))
            ),
            DsCheck::ProvablyInsecure
        );

        // 3. Secure NSEC matching `zone` WITHOUT NS (normal host inside signed zone) -> Inconclusive.
        let mut nsec_host = Record::from_rdata(
            zone.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("other.example.").unwrap(),
                [RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            ))),
        );
        nsec_host.proof = Proof::Secure;
        let mut nr_host = NoRecords::new(ds_query.clone(), ResponseCode::NoError);
        nr_host.soa = Some(Box::new(make_soa(&parent, Proof::Secure)));
        nr_host.authorities = Some(vec![nsec_host].into());
        assert_eq!(
            classify_ds_result(
                &zone,
                &Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(
                    nr_host
                ))))
            ),
            DsCheck::Inconclusive
        );

        // 4. Secure NSEC3 covering `zone` with opt-out -> ProvablyInsecure; without opt-out -> Inconclusive.
        let zone_hash = Nsec3HashAlgorithm::SHA1.hash(&[], &zone, 0).unwrap();
        let mut owner_bytes = zone_hash.as_ref().to_vec();
        let mut next_bytes = zone_hash.as_ref().to_vec();
        // Construct a single-step span strictly bracketing `zone_hash` (wrapping if needed).
        owner_bytes[0] = owner_bytes[0].wrapping_sub(1);
        next_bytes[0] = next_bytes[0].wrapping_add(1);
        let owner_name =
            Name::from_ascii(format!("{}.{}", base32hex_encode(&owner_bytes), parent)).unwrap();

        let make_nsec3_nr =
            |owner: Name, next: Vec<u8>, opt_out: bool, types: &[RecordType], proof: Proof| {
                let mut nsec3_rec = Record::from_rdata(
                    owner,
                    300,
                    RData::DNSSEC(DNSSECRData::NSEC3(
                        NSEC3::try_new(
                            Nsec3HashAlgorithm::SHA1,
                            opt_out,
                            0,
                            vec![],
                            next,
                            types.iter().copied(),
                        )
                        .unwrap(),
                    )),
                );
                nsec3_rec.proof = proof;
                let mut nr = NoRecords::new(ds_query.clone(), ResponseCode::NoError);
                nr.soa = Some(Box::new(make_soa(&parent, proof)));
                nr.authorities = Some(vec![nsec3_rec].into());
                Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(
                    nr,
                ))))
            };

        assert_eq!(
            classify_ds_result(
                &zone,
                &make_nsec3_nr(
                    owner_name.clone(),
                    next_bytes.clone(),
                    true,
                    &[],
                    Proof::Secure
                )
            ),
            DsCheck::ProvablyInsecure
        );
        assert_eq!(
            classify_ds_result(
                &zone,
                &make_nsec3_nr(
                    owner_name.clone(),
                    next_bytes.clone(),
                    false,
                    &[],
                    Proof::Secure
                )
            ),
            DsCheck::Inconclusive
        );
        // Insecure or Bogus proof on the same NSEC3 must NOT trigger ProvablyInsecure.
        assert_eq!(
            classify_ds_result(
                &zone,
                &make_nsec3_nr(
                    owner_name.clone(),
                    next_bytes.clone(),
                    true,
                    &[],
                    Proof::Insecure
                )
            ),
            DsCheck::Inconclusive
        );
        assert_eq!(
            classify_ds_result(
                &zone,
                &make_nsec3_nr(owner_name, next_bytes.clone(), true, &[], Proof::Bogus)
            ),
            DsCheck::Inconclusive
        );

        // 5. Matching NSEC3 at `zone` with NS -> ProvablyInsecure; without NS (even opt-out=true) -> Inconclusive.
        let matching_owner = Name::from_ascii(format!(
            "{}.{}",
            base32hex_encode(zone_hash.as_ref()),
            parent
        ))
        .unwrap();
        assert_eq!(
            classify_ds_result(
                &zone,
                &make_nsec3_nr(
                    matching_owner.clone(),
                    next_bytes.clone(),
                    false,
                    &[RecordType::NS],
                    Proof::Secure
                )
            ),
            DsCheck::ProvablyInsecure
        );
        assert_eq!(
            classify_ds_result(
                &zone,
                &make_nsec3_nr(
                    matching_owner,
                    next_bytes,
                    true,
                    &[RecordType::A, RecordType::RRSIG],
                    Proof::Secure
                )
            ),
            DsCheck::Inconclusive
        );

        // 6. NXDomain, child-owned SOA, DnssecBogus, and non-Secure Ok NODATA -> Inconclusive.
        let mut nr_nx = NoRecords::new(ds_query.clone(), ResponseCode::NXDomain);
        nr_nx.soa = Some(Box::new(make_soa(&parent, Proof::Secure)));
        nr_nx.authorities = Some(vec![nsec_deleg.clone()].into());
        assert_eq!(
            classify_ds_result(
                &zone,
                &Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(
                    nr_nx
                ))))
            ),
            DsCheck::Inconclusive
        );

        let mut nr_self_soa = NoRecords::new(ds_query, ResponseCode::NoError);
        nr_self_soa.soa = Some(Box::new(make_soa(&zone, Proof::Secure)));
        nr_self_soa.authorities = Some(vec![nsec_deleg.clone()].into());
        assert_eq!(
            classify_ds_result(
                &zone,
                &Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(
                    nr_self_soa
                ))))
            ),
            DsCheck::Inconclusive
        );

        assert_eq!(
            classify_ds_result(
                &zone,
                &Err(RecursorError::Net(NetError::Dns(DnsError::DnssecBogus)))
            ),
            DsCheck::Inconclusive
        );

        for proof in [Proof::Bogus, Proof::Insecure] {
            let mut rec = nsec_deleg.clone();
            rec.proof = proof;
            let mut ok_nodata = Message::response(1, OpCode::Query);
            ok_nodata.add_authority(rec);
            assert_eq!(
                classify_ds_result(&zone, &Ok(ok_nodata)),
                DsCheck::Inconclusive
            );
        }
    }

    #[test]
    fn build_recursor_options_wires_qname_case_and_opportunistic_encryption() {
        // Defaults: relaxed QNAME minimization, case_randomization=false, opportunistic_encryption=Enabled.
        let def = RecursorConfig::default();
        let (_, opts_def) = build_recursor_options(&IANA_ROOT_HINTS, &def, false, false);
        assert_eq!(opts_def.qname_minimization, QNameMinimization::Relaxed);
        assert!(!opts_def.case_randomization);
        assert_eq!(
            opts_def.opportunistic_encryption,
            OpportunisticEncryption::Enabled {
                config: OpportunisticEncryptionConfig::default(),
            }
        );

        // Strict QNAME minimization + case_randomization=true + opportunistic_encryption=Disabled.
        let strict_cfg = RecursorConfig {
            qname_minimization: QNameMinimizationMode::Strict,
            case_randomization: true,
            opportunistic_encryption: false,
            ..RecursorConfig::default()
        };
        let (_, opts_strict) = build_recursor_options(&IANA_ROOT_HINTS, &strict_cfg, false, false);
        assert_eq!(opts_strict.qname_minimization, QNameMinimization::Strict);
        assert!(opts_strict.case_randomization);
        assert_eq!(
            opts_strict.opportunistic_encryption,
            OpportunisticEncryption::Disabled
        );

        // Constructing LocalRecursor succeeds with both enabled and disabled opportunistic encryption.
        assert!(LocalRecursor::with_roots(&IANA_ROOT_HINTS, &strict_cfg, true).is_ok());
    }

    #[test]
    fn outbound_qps_limiter_enforces_window_and_resets_monotonically() {
        let limiter = OutboundQpsLimiter::new(3);
        assert!(limiter.try_acquire_at(10));
        assert!(limiter.try_acquire_at(10));
        assert!(limiter.try_acquire_at(10));
        assert!(!limiter.try_acquire_at(10));
        assert!(!limiter.try_acquire_at(10));

        // Advancing to a newer second resets the window.
        assert!(limiter.try_acquire_at(11));
        assert!(limiter.try_acquire_at(11));
        // A delayed caller with an older timestamp must not roll the window backwards.
        assert!(limiter.try_acquire_at(10));
        assert!(!limiter.try_acquire_at(11));
        assert!(!limiter.try_acquire_at(10));
    }

    #[tokio::test]
    async fn query_outbound_qps_guard_allows_budget_and_rejects_excess() {
        let cfg = RecursorConfig {
            dnssec: false,
            ipv4_only: true,
            max_outbound_qps: 2,
            ..RecursorConfig::default()
        };
        let rec =
            LocalRecursor::with_roots(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &cfg, true).unwrap();
        let q = Query::query(Name::from_ascii("example.test.").unwrap(), RecordType::A);

        // First 2 queries pass the QPS guard and time out at hickory (Duration::ZERO).
        let before = crate::diagnostics();
        let e1 = rec
            .query(&q, false, false, Duration::ZERO)
            .await
            .unwrap_err();
        let e2 = rec
            .query(&q, false, false, Duration::ZERO)
            .await
            .unwrap_err();
        assert!(
            e1.to_string().contains("timed out"),
            "expected timeout, got {e1}"
        );
        assert!(
            e2.to_string().contains("timed out"),
            "expected timeout, got {e2}"
        );

        // 3rd and 4th queries within the same second are rejected before hitting hickory.
        let e3 = rec
            .query(&q, false, false, Duration::ZERO)
            .await
            .unwrap_err();
        let e4 = rec
            .query(&q, false, false, Duration::ZERO)
            .await
            .unwrap_err();
        assert!(
            e3.to_string().contains("outbound QPS limit"),
            "expected QPS limit error, got {e3}"
        );
        assert!(
            e4.to_string().contains("outbound QPS limit"),
            "expected QPS limit error, got {e4}"
        );

        let snap = rec.snapshot();
        assert_eq!(snap.max_outbound_qps, 2);
        assert_eq!(snap.queries_total, 2);
        assert_eq!(snap.timeouts, 2);
        assert_eq!(snap.outbound_rate_limited, 2);
        let after = crate::diagnostics();
        for reason in ["timeout", "rate_limited"] {
            assert!(
                after["recursive"][reason].as_u64().unwrap()
                    >= before["recursive"][reason].as_u64().unwrap() + 2
            );
        }
    }

    #[tokio::test]
    async fn native_error_diagnostics_preserve_dnssec_servfail_and_hard_errors() {
        let cfg = RecursorConfig {
            dnssec: true,
            ipv4_only: true,
            ..Default::default()
        };
        let rec =
            LocalRecursor::with_roots(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &cfg, true).unwrap();
        let q = Query::query(Name::from_ascii("broken.test.").unwrap(), RecordType::A);
        for (error, reason) in [
            (
                RecursorError::Net(NetError::Dns(DnsError::DnssecBogus)),
                "validation",
            ),
            (RecursorError::QueryBudgetExceeded, "limit"),
            (RecursorError::Net(NetError::NoConnections), "transport"),
            (RecursorError::Net(NetError::Timeout), "timeout"),
        ] {
            let before = crate::diagnostics()["recursive"][reason].as_u64().unwrap();
            // An expired deadline precludes any DS retry traffic.
            let result = rec
                .finish_resolution(
                    std::borrow::Cow::Borrowed(&q),
                    Err(error),
                    true,
                    false,
                    Instant::now(),
                    true,
                )
                .await;
            if reason == "validation" {
                let msg = result.unwrap();
                assert_eq!(msg.metadata.response_code, ResponseCode::ServFail);
                assert!(!msg.metadata.authentic_data);
            } else {
                assert!(result.is_err());
            }
            assert!(crate::diagnostics()["recursive"][reason].as_u64().unwrap() > before);
        }
    }

    #[tokio::test]
    async fn reprime_updates_counters_and_timestamps() {
        let cfg = RecursorConfig {
            dnssec: false,
            ipv4_only: true,
            prime: false,
            reprime_interval_secs: 3600,
            ..RecursorConfig::default()
        };
        let rec =
            LocalRecursor::with_roots(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &cfg, true).unwrap();
        assert!(!rec.prime_enabled());
        assert_eq!(rec.reprime_interval_secs(), 3600);
        assert_eq!(rec.snapshot().reprime_count, 0);
        assert_eq!(rec.snapshot().last_primed_unix, None);

        let (_ok, total, _ms) = rec.reprime_with_timeout(Duration::ZERO).await;
        // Without DNSSEC, priming queries root NS + PRIME_TLDS.
        assert_eq!(total, 1 + PRIME_TLDS.len());

        let snap = rec.snapshot();
        assert!(snap.primed);
        assert!(snap.last_primed_unix.is_some());
        assert_eq!(snap.primed_at_unix, snap.last_primed_unix);
        assert_eq!(snap.reprime_count, 1);
        assert_eq!(snap.prime_ok + snap.prime_failed, total as u64);
        assert_eq!(snap.reprime_interval_secs, 3600);

        rec.reprime_with_timeout(Duration::ZERO).await;
        assert_eq!(rec.snapshot().reprime_count, 2);
    }

    #[test]
    fn snapshot_reflects_config_and_serde_round_trip() {
        let cfg_v4 = RecursorConfig {
            dnssec: true,
            ns_cache_size: 2048,
            record_cache_size: 16384,
            validation_cache_size: 4096,
            ipv4_only: true,
            qname_minimization: QNameMinimizationMode::Strict,
            case_randomization: true,
            opportunistic_encryption: true,
            reprime_interval_secs: 7200,
            max_outbound_qps: 250,
            ..RecursorConfig::default()
        };
        let rec_v4 = LocalRecursor::with_roots(&IANA_ROOT_HINTS, &cfg_v4, true).unwrap();
        assert!(rec_v4.prime_enabled());
        assert_eq!(rec_v4.reprime_interval_secs(), 7200);
        let snap_v4 = rec_v4.snapshot();
        assert!(snap_v4.dnssec);
        assert_eq!(snap_v4.ipv4_only_mode, "configured");
        assert_eq!(snap_v4.roots, 13);
        assert_eq!(snap_v4.ns_cache_size, 2048);
        assert_eq!(snap_v4.record_cache_size, 16384);
        assert_eq!(snap_v4.validation_cache_size, 4096);
        assert_eq!(snap_v4.qname_minimization, "strict");
        assert!(snap_v4.case_randomization);
        assert!(snap_v4.opportunistic_encryption);
        assert_eq!(snap_v4.encrypted_nameservers, 0);
        assert_eq!(snap_v4.queries_total, 0);
        assert_eq!(snap_v4.dnssec_secure, 0);
        assert_eq!(snap_v4.dnssec_insecure, 0);
        assert_eq!(snap_v4.dnssec_bogus, 0);
        assert_eq!(snap_v4.dnssec_ds_fallback, 0);
        assert_eq!(snap_v4.cname_revalidated, 0);
        assert_eq!(snap_v4.timeouts, 0);
        assert_eq!(snap_v4.errors, 0);
        assert!(!snap_v4.primed);
        assert_eq!(snap_v4.primed_at_unix, None);
        assert_eq!(snap_v4.last_primed_unix, None);
        assert_eq!(snap_v4.prime_ok, 0);
        assert_eq!(snap_v4.prime_failed, 0);
        assert_eq!(snap_v4.prime_elapsed_ms, 0);
        assert_eq!(snap_v4.reprime_count, 0);
        assert_eq!(snap_v4.reprime_interval_secs, 7200);
        assert_eq!(snap_v4.max_outbound_qps, 250);
        assert_eq!(snap_v4.outbound_rate_limited, 0);

        let json = serde_json::to_string(&snap_v4).unwrap();
        let round_trip: RecursorSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, snap_v4);

        let cfg_plain = RecursorConfig {
            dnssec: false,
            ipv4_only: false,
            opportunistic_encryption: false,
            ..RecursorConfig::default()
        };
        let rec_plain = LocalRecursor::with_roots(&IANA_ROOT_HINTS, &cfg_plain, true).unwrap();
        let snap_plain = rec_plain.snapshot();
        assert!(!snap_plain.dnssec);
        assert_eq!(snap_plain.ipv4_only_mode, "off");
        assert_eq!(snap_plain.roots, 26);
        assert_eq!(snap_plain.validation_cache_size, 0);
        assert_eq!(snap_plain.qname_minimization, "relaxed");
        assert!(!snap_plain.case_randomization);
        assert!(!snap_plain.opportunistic_encryption);
        assert_eq!(snap_plain.max_outbound_qps, 0);
        assert_eq!(snap_plain.reprime_interval_secs, 21_600);
    }

    #[tokio::test]
    async fn query_timeout_and_answer_outcome_counters() {
        let cfg = RecursorConfig {
            dnssec: true,
            ipv4_only: true,
            ..RecursorConfig::default()
        };
        let rec =
            LocalRecursor::with_roots(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &cfg, true).unwrap();

        let q = Query::query(Name::from_ascii("example.test.").unwrap(), RecordType::A);
        let err = rec.query(&q, true, false, Duration::ZERO).await;
        assert!(err.is_err());

        // Exercise answer-outcome classification directly for AD=1, AD=0 non-error, and error rcodes.
        let mut secure_msg = empty_response(&q, ResponseCode::NoError, false);
        secure_msg.metadata.authentic_data = true;
        rec.record_answer_outcome(&secure_msg);

        let insecure_noerror = empty_response(&q, ResponseCode::NoError, false);
        rec.record_answer_outcome(&insecure_noerror);

        let insecure_nxdomain = empty_response(&q, ResponseCode::NXDomain, false);
        rec.record_answer_outcome(&insecure_nxdomain);

        let refused = empty_response(&q, ResponseCode::Refused, false);
        rec.record_answer_outcome(&refused);

        let snap = rec.snapshot();
        assert_eq!(snap.queries_total, 1);
        assert_eq!(snap.timeouts, 1);
        assert_eq!(snap.errors, 0);
        assert_eq!(snap.dnssec_secure, 1);
        assert_eq!(snap.dnssec_insecure, 2);
        assert_eq!(snap.dnssec_bogus, 0);
    }

    #[test]
    fn render_recursor_metrics_emits_all_series_and_gauges() {
        let snap = RecursorSnapshot {
            dnssec: true,
            ipv4_only_mode: "auto-detected".into(),
            roots: 13,
            ns_cache_size: 4096,
            record_cache_size: 65536,
            validation_cache_size: 8192,
            qname_minimization: "relaxed".into(),
            case_randomization: true,
            opportunistic_encryption: true,
            encrypted_nameservers: 7,
            queries_total: 42,
            dnssec_secure: 30,
            dnssec_insecure: 8,
            dnssec_bogus: 1,
            dnssec_ds_fallback: 2,
            cname_revalidated: 3,
            timeouts: 1,
            errors: 4,
            primed: true,
            primed_at_unix: Some(1_700_000_000),
            last_primed_unix: Some(1_700_000_000),
            prime_ok: 12,
            prime_failed: 0,
            prime_elapsed_ms: 150,
            reprime_count: 5,
            reprime_interval_secs: 21_600,
            max_outbound_qps: 500,
            outbound_rate_limited: 9,
        };
        let mut out = String::new();
        render(&mut out, &snap);
        for expected in [
            "# TYPE warren_recursor_queries_total counter\nwarren_recursor_queries_total 42\n",
            "# TYPE warren_recursor_dnssec_total counter\n",
            "warren_recursor_dnssec_total{outcome=\"secure\"} 30\n",
            "warren_recursor_dnssec_total{outcome=\"insecure\"} 8\n",
            "warren_recursor_dnssec_total{outcome=\"bogus\"} 1\n",
            "warren_recursor_dnssec_total{outcome=\"ds_fallback\"} 2\n",
            "# TYPE warren_recursor_cname_revalidated_total counter\nwarren_recursor_cname_revalidated_total 3\n",
            "# TYPE warren_recursor_timeouts_total counter\nwarren_recursor_timeouts_total 1\n",
            "# TYPE warren_recursor_errors_total counter\nwarren_recursor_errors_total 4\n",
            "# TYPE warren_recursor_primed gauge\nwarren_recursor_primed 1\n",
            "# TYPE warren_recursor_ipv4_only gauge\nwarren_recursor_ipv4_only 1\n",
            "# TYPE warren_recursor_encrypted_nameservers gauge\nwarren_recursor_encrypted_nameservers 7\n",
            "# TYPE warren_recursor_reprime_total counter\nwarren_recursor_reprime_total 5\n",
            "# TYPE warren_recursor_outbound_rate_limited_total counter\nwarren_recursor_outbound_rate_limited_total 9\n",
        ] {
            assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
        }

        let off_snap = RecursorSnapshot {
            ipv4_only_mode: "off".into(),
            primed: false,
            primed_at_unix: None,
            last_primed_unix: None,
            encrypted_nameservers: 0,
            reprime_count: 0,
            outbound_rate_limited: 0,
            ..snap
        };
        let mut off_out = String::new();
        render(&mut off_out, &off_snap);
        assert!(off_out.contains("warren_recursor_primed 0\n"));
        assert!(off_out.contains("warren_recursor_ipv4_only 0\n"));
        assert!(off_out.contains("warren_recursor_encrypted_nameservers 0\n"));
        assert!(off_out.contains("warren_recursor_reprime_total 0\n"));
        assert!(off_out.contains("warren_recursor_outbound_rate_limited_total 0\n"));
    }
}
