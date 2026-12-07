//! Bounded per-client query statistics and anomaly detection. Pure Rust (no host calls) so it
//! is unit-tested natively with `cargo test`.
//!
//! Per client: 60 one-minute + 24 one-hour buckets of (queries, blocked, new names);
//! space-saving top-k sketches (32 domains, 16 blocked) halved every hour; a two-generation
//! bloom filter (2 x 16 Kib, remembers the last 1000-2000 distinct names) of names already
//! seen. About 5 KiB + top-k names per client, at most
//! `max_clients` clients (least recently seen evicted). Time comes from event timestamps.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub const TOP_K: usize = 32;
pub const TOP_BLOCKED_K: usize = 16;
/// 16 Kib per generation; with 3 hashes and <= 1000 inserts the false-positive rate is ~0.5%
/// per generation (~1% for the pair).
const BLOOM_WORDS: usize = 256;
const BLOOM_ROTATE: u32 = 1000;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct AlertCfg {
    pub enabled: bool,
    /// Last-minute queries above this multiple of the previous hour's per-minute mean.
    pub rate_factor: f64,
    /// ...and at least this many queries in that minute.
    pub rate_min_queries: u64,
    /// Never-seen names within one minute that trigger an alert (0 disables).
    pub new_domains_per_minute: u64,
    /// Seconds a client must be known before it can alert (baseline warm-up).
    pub warmup_secs: u64,
    /// Seconds between alerts of the same kind for the same client.
    pub cooldown_secs: u64,
    /// Clients (IP or CIDR) never alerted on.
    pub allow_clients: Vec<String>,
}

impl Default for AlertCfg {
    fn default() -> Self {
        Self { enabled: true, rate_factor: 10.0, rate_min_queries: 300, new_domains_per_minute: 50, warmup_secs: 3600, cooldown_secs: 3600, allow_clients: vec![] }
    }
}

pub fn fx(s: &str) -> u64 {
    let mut h: u64 = 0;
    for chunk in s.as_bytes().chunks(8) {
        let mut b = [0u8; 8];
        b[..chunk.len()].copy_from_slice(chunk);
        h = (h.rotate_left(5) ^ u64::from_le_bytes(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^ (h >> 33)
}

/// Space-saving top-k (Metwally et al.).
#[derive(Debug, Clone, Default)]
pub struct TopK<const K: usize> {
    slots: Vec<(u64, u64, Box<str>)>,
}

impl<const K: usize> TopK<K> {
    pub fn add(&mut self, h: u64, name: &str) {
        if let Some(s) = self.slots.iter_mut().find(|s| s.0 == h) {
            s.1 += 1;
        } else if self.slots.len() < K {
            self.slots.push((h, 1, name.into()));
        } else if let Some(min) = self.slots.iter_mut().min_by_key(|s| s.1) {
            *min = (h, min.1 + 1, name.into());
        }
    }
    fn decay(&mut self) {
        for s in &mut self.slots {
            s.1 /= 2;
        }
        self.slots.retain(|s| s.1 > 0);
    }
    pub fn top(&self, n: usize) -> Vec<(String, u64)> {
        let mut v: Vec<_> = self.slots.iter().map(|s| (s.2.to_string(), s.1)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }
    pub fn len(&self) -> usize {
        self.slots.len()
    }
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Bucket {
    slot: u64,
    queries: u32,
    blocked: u32,
    new: u32,
}

impl Bucket {
    fn add(&mut self, o: &Bucket) {
        self.queries += o.queries;
        self.blocked += o.blocked;
        self.new += o.new;
    }
}

#[derive(Debug, Clone)]
struct Seen {
    cur: [u64; BLOOM_WORDS],
    old: [u64; BLOOM_WORDS],
    inserts: u32,
}

impl Default for Seen {
    fn default() -> Self {
        Self { cur: [0; BLOOM_WORDS], old: [0; BLOOM_WORDS], inserts: 0 }
    }
}

impl Seen {
    fn bits(h: u64) -> [usize; 3] {
        let n = BLOOM_WORDS * 64;
        [(h as usize) % n, ((h >> 21) as usize) % n, ((h >> 42) as usize) % n]
    }
    fn has(set: &[u64; BLOOM_WORDS], b: &[usize; 3]) -> bool {
        b.iter().all(|i| set[i / 64] & (1 << (i % 64)) != 0)
    }
    /// Insert; true if (probably) never seen.
    fn insert(&mut self, h: u64) -> bool {
        let b = Self::bits(h);
        if Self::has(&self.cur, &b) {
            return false;
        }
        let new = !Self::has(&self.old, &b);
        for i in b {
            self.cur[i / 64] |= 1 << (i % 64);
        }
        self.inserts += 1;
        if self.inserts >= BLOOM_ROTATE {
            self.old = self.cur;
            self.cur = [0; BLOOM_WORDS];
            self.inserts = 0;
        }
        new
    }
}

#[derive(Debug, Clone)]
struct Client {
    first_min: u64,
    last_min: u64,
    last_checked_min: Option<u64>,
    last_ms: u64,
    hours_decayed: u64,
    minutes: [Bucket; 60],
    hours: [Bucket; 24],
    top: TopK<TOP_K>,
    top_blocked: TopK<TOP_BLOCKED_K>,
    seen: Seen,
    recent_new: Vec<String>,
    last_rate_alert: Option<u64>,
    last_new_alert: Option<u64>,
}

impl Client {
    fn new(m: u64) -> Self {
        Self {
            first_min: m,
            last_min: m,
            last_checked_min: None,
            last_ms: 0,
            hours_decayed: m / 60,
            minutes: [Bucket::default(); 60],
            hours: [Bucket::default(); 24],
            top: TopK::default(),
            top_blocked: TopK::default(),
            seen: Seen::default(),
            recent_new: vec![],
            last_rate_alert: None,
            last_new_alert: None,
        }
    }

    fn bucket(arr: &mut [Bucket], slot: u64) -> &mut Bucket {
        let n = arr.len() as u64;
        let b = &mut arr[(slot % n) as usize];
        if b.slot != slot || b.queries == 0 {
            *b = Bucket { slot, ..Default::default() };
        }
        b
    }

    /// Minute buckets with age in `[to_ago, from_ago)` relative to `now`.
    fn minute_sum(&self, now: u64, from_ago: u64, to_ago: u64) -> Bucket {
        let mut s = Bucket::default();
        for b in self.minutes.iter().filter(|b| b.queries > 0 && b.slot <= now) {
            let age = now - b.slot;
            if age >= to_ago && age < from_ago {
                s.add(b);
            }
        }
        s
    }

    fn window(&self, now: u64, since_mins: u64) -> Bucket {
        if since_mins <= 60 {
            return self.minute_sum(now, since_mins, 0);
        }
        let now_h = now / 60;
        let hours = since_mins.div_ceil(60).min(24);
        let mut s = Bucket::default();
        for b in self.hours.iter().filter(|b| b.queries > 0 && b.slot <= now_h && now_h - b.slot < hours) {
            s.add(b);
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Anomaly {
    RateSpike { client: String, last_minute: u64, baseline_per_min: f64 },
    NewDomains { client: String, count: u64, examples: Vec<String> },
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientReport {
    pub client: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub queries: u64,
    pub blocked: u64,
    pub new_domains: u64,
    pub qpm: f64,
    pub new_per_min: f64,
    pub last_seen_ms: u64,
    pub top_domains: Vec<(String, u64)>,
    pub top_blocked: Vec<(String, u64)>,
}

/// Parsed `allow_clients` entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Net(IpAddr, u8);

impl Net {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (ip, len) = match s.split_once('/') {
            Some((a, l)) => {
                let ip: IpAddr = a.trim().parse().ok()?;
                let len: u8 = l.trim().parse().ok()?;
                let max = if ip.is_ipv4() { 32 } else { 128 };
                if len > max {
                    return None;
                }
                (ip, len)
            }
            None => {
                let ip: IpAddr = s.parse().ok()?;
                (ip, if ip.is_ipv4() { 32 } else { 128 })
            }
        };
        Some(Self(ip, len))
    }
    fn contains(&self, ip: &IpAddr) -> bool {
        match (self.0, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let m = if self.1 == 0 { 0 } else { u32::MAX << (32 - self.1.min(32)) };
                u32::from(n) & m == u32::from(*a) & m
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let m = if self.1 == 0 { 0 } else { u128::MAX << (128 - self.1.min(128)) };
                u128::from(n) & m == u128::from(*a) & m
            }
            _ => false,
        }
    }
}

pub struct Stats {
    clients: HashMap<IpAddr, Client>,
    pub max_clients: usize,
    pub alerts: AlertCfg,
    allow: Vec<Net>,
    pub names: HashMap<IpAddr, String>,
    /// Latest event minute seen (the plugin's clock).
    pub now_min: u64,
    /// Last minute at which pending client buckets were swept for anomalies.
    last_sweep_min: u64,
    pub events: u64,
}

impl Stats {
    pub fn try_new(max_clients: usize, alerts: AlertCfg) -> Result<Self, String> {
        let allow = alerts
            .allow_clients
            .iter()
            .map(|s| Net::parse(s).ok_or_else(|| format!("alerts.allow_clients: invalid IP or CIDR {s:?}")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            clients: HashMap::new(),
            max_clients: max_clients.max(1),
            alerts,
            allow,
            names: HashMap::new(),
            now_min: 0,
            last_sweep_min: 0,
            events: 0,
        })
    }

    pub fn new(max_clients: usize, alerts: AlertCfg) -> Self {
        Self::try_new(max_clients, alerts).expect("valid alerts.allow_clients")
    }

    pub fn len(&self) -> usize {
        self.clients.len()
    }
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }

    /// Flush/check pending completed minute buckets for all active clients when the minute clock advances.
    /// Catches one-shot bursts from clients that go quiet after bursting.
    pub fn sweep(&mut self, ts_ms: u64) -> Vec<Anomaly> {
        let now = ts_ms / 60_000;
        self.now_min = self.now_min.max(now);
        self.sweep_pending()
    }

    fn sweep_pending(&mut self) -> Vec<Anomaly> {
        let now = self.now_min;
        if now <= self.last_sweep_min {
            return vec![];
        }
        self.last_sweep_min = now;
        let mut out = vec![];
        for (&ip, cl) in &mut self.clients {
            if now > cl.last_min && cl.last_checked_min != Some(cl.last_min) {
                out.extend(check(&self.alerts, &self.allow, ip, cl, now));
                cl.last_checked_min = Some(cl.last_min);
            }
        }
        out
    }

    /// Record one event; returns anomalies detected at minute rollover (including swept quiet clients).
    pub fn record(&mut self, client: IpAddr, name: &str, blocked: bool, ts_ms: u64) -> Vec<Anomaly> {
        let now = ts_ms / 60_000;
        self.now_min = self.now_min.max(now);
        self.events += 1;
        if !self.clients.contains_key(&client)
            && self.clients.len() >= self.max_clients
            && let Some(v) = self.clients.iter().min_by_key(|(_, c)| c.last_ms).map(|(k, _)| *k)
        {
            self.clients.remove(&v);
        }
        let c = self.clients.entry(client).or_insert_with(|| Client::new(now));
        let mut out = vec![];
        if now > c.last_min && c.last_checked_min != Some(c.last_min) {
            out = check(&self.alerts, &self.allow, client, c, now);
            c.last_checked_min = Some(c.last_min);
        }
        c.last_min = c.last_min.max(now);
        c.last_ms = c.last_ms.max(ts_ms);
        let now_h = now / 60;
        while c.hours_decayed < now_h {
            if now_h - c.hours_decayed > 24 {
                c.hours_decayed = now_h - 24;
            }
            c.top.decay();
            c.top_blocked.decay();
            c.hours_decayed += 1;
        }
        let h = fx(name);
        let new = c.seen.insert(h);
        c.top.add(h, name);
        if blocked {
            c.top_blocked.add(h, name);
        }
        if new {
            if c.recent_new.len() >= 5 {
                c.recent_new.remove(0);
            }
            c.recent_new.push(name.to_string());
        }
        for b in [Client::bucket(&mut c.minutes, now), Client::bucket(&mut c.hours, now_h)] {
            b.queries += 1;
            b.blocked += blocked as u32;
            b.new += new as u32;
        }
        if self.now_min > self.last_sweep_min {
            out.extend(self.sweep_pending());
        }
        out
    }

    /// Clients busiest first; `client` filters to one; window `since_mins` (1 min .. 24 h).
    pub fn report(&self, client: Option<IpAddr>, since_mins: u64, limit: usize) -> Vec<ClientReport> {
        let since = since_mins.clamp(1, 24 * 60);
        let now = self.now_min;
        let mut v: Vec<ClientReport> = self
            .clients
            .iter()
            .filter(|(ip, _)| client.is_none_or(|x| x == **ip))
            .filter_map(|(ip, c)| {
                let w = c.window(now, since);
                if w.queries == 0 && client.is_none() {
                    return None;
                }
                let mins = since.min(now.saturating_sub(c.first_min) + 1) as f64;
                let r2 = |x: f64| (x * 100.0).round() / 100.0;
                Some(ClientReport {
                    client: ip.to_string(),
                    name: self.names.get(ip).cloned(),
                    queries: w.queries as u64,
                    blocked: w.blocked as u64,
                    new_domains: w.new as u64,
                    qpm: r2(w.queries as f64 / mins),
                    new_per_min: r2(w.new as f64 / mins),
                    last_seen_ms: c.last_ms,
                    top_domains: c.top.top(limit),
                    top_blocked: c.top_blocked.top(limit),
                })
            })
            .collect();
        v.sort_by(|a, b| b.queries.cmp(&a.queries).then_with(|| a.client.cmp(&b.client)));
        v
    }

    /// Network-wide totals and merged top lists plus per-client rows.
    pub fn summary(&self, since_mins: u64, limit: usize) -> serde_json::Value {
        let clients = self.report(None, since_mins, limit);
        let merge = |f: fn(&ClientReport) -> &Vec<(String, u64)>| {
            let mut m: HashMap<&str, u64> = HashMap::new();
            for c in &clients {
                for (d, n) in f(c) {
                    *m.entry(d).or_default() += n;
                }
            }
            let mut v: Vec<_> = m.into_iter().collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
            v.truncate(limit);
            v.into_iter().map(|(d, n)| serde_json::json!({"domain": d, "count": n})).collect::<Vec<_>>()
        };
        serde_json::json!({
            "since_minutes": since_mins.clamp(1, 24 * 60),
            "clients": clients.len(),
            "queries": clients.iter().map(|c| c.queries).sum::<u64>(),
            "blocked": clients.iter().map(|c| c.blocked).sum::<u64>(),
            "new_domains": clients.iter().map(|c| c.new_domains).sum::<u64>(),
            "top_domains": merge(|c| &c.top_domains),
            "top_blocked": merge(|c| &c.top_blocked),
            "per_client": clients,
        })
    }
}

fn check(a: &AlertCfg, allow: &[Net], ip: IpAddr, c: &mut Client, now: u64) -> Vec<Anomaly> {
    if !a.enabled || now.saturating_sub(c.first_min) * 60 < a.warmup_secs || allow.iter().any(|n| n.contains(&ip)) {
        return vec![];
    }
    let prev = c.last_min;
    let last = c.minute_sum(prev, 1, 0);
    let base = c.minute_sum(prev, 60, 1).queries as f64 / 59.0;
    let cool = |t: Option<u64>| t.is_none_or(|t| now.saturating_sub(t) * 60 >= a.cooldown_secs);
    let mut out = vec![];
    if last.queries as u64 >= a.rate_min_queries && last.queries as f64 > a.rate_factor * base.max(1.0) && cool(c.last_rate_alert) {
        c.last_rate_alert = Some(now);
        out.push(Anomaly::RateSpike { client: ip.to_string(), last_minute: last.queries as u64, baseline_per_min: (base * 10.0).round() / 10.0 });
    }
    if a.new_domains_per_minute > 0 && last.new as u64 >= a.new_domains_per_minute && cool(c.last_new_alert) {
        c.last_new_alert = Some(now);
        out.push(Anomaly::NewDomains { client: ip.to_string(), count: last.new as u64, examples: c.recent_new.clone() });
    }
    out
}

/// `30m`, `1h`, `2d`, `90` (minutes) -> minutes.
pub fn parse_since(s: &str) -> Option<u64> {
    let s = s.trim();
    let (n, unit) = s.find(|c: char| !c.is_ascii_digit()).map(|i| s.split_at(i)).unwrap_or((s, "m"));
    let n: u64 = n.parse().ok()?;
    match unit {
        "s" => Some(n.div_ceil(60)),
        "m" | "min" => Some(n),
        "h" => n.checked_mul(60),
        "d" => n.checked_mul(1440),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60_000;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn quiet() -> AlertCfg {
        AlertCfg { warmup_secs: 0, ..Default::default() }
    }

    #[test]
    fn topk_keeps_heavy_hitters() {
        let mut t = TopK::<4>::default();
        for i in 0..1000 {
            let n = if i % 3 == 0 { "heavy.com".to_string() } else { format!("noise{i}.com") };
            t.add(fx(&n), &n);
        }
        assert_eq!(t.top(1)[0].0, "heavy.com");
        assert!(t.top(1)[0].1 >= 333);
        assert!(t.len() <= 4);
    }

    #[test]
    fn bloom_new_and_low_false_positives() {
        let mut s = Seen::default();
        assert!(s.insert(fx("a.com")));
        assert!(!s.insert(fx("a.com")));
        let fp = (0..BLOOM_ROTATE * 2).filter(|i| !s.insert(fx(&format!("n{i}.example")))).count();
        assert!(fp < (BLOOM_ROTATE as usize * 2 / 20), "false positives {fp}");
    }

    #[test]
    fn windows_rates_and_report() {
        let mut st = Stats::new(100, quiet());
        let c = ip("192.168.1.5");
        for m in 0..10 {
            for _ in 0..6 {
                st.record(c, "a.com", false, m * MIN);
            }
            st.record(c, "ads.com", true, m * MIN);
        }
        let cl = &st.clients[&c];
        assert_eq!(cl.window(9, 1).queries, 7);
        assert_eq!(cl.window(9, 5).queries, 35);
        assert_eq!(cl.window(9, 60).queries, 70);
        assert_eq!(cl.window(9, 120).queries, 70);
        assert_eq!(cl.window(9, 60).blocked, 10);
        assert_eq!(cl.window(9, 60).new, 2);
        let r = st.report(Some(c), 60, 5);
        assert_eq!(r[0].top_domains[0], ("a.com".into(), 60));
        assert_eq!(r[0].top_blocked, vec![("ads.com".into(), 10)]);
        assert_eq!(r[0].qpm, 7.0);
        assert_eq!(st.summary(60, 3)["top_blocked"][0]["domain"], "ads.com");
    }

    #[test]
    fn rate_spike_cooldown_and_allow() {
        let mut a = quiet();
        a.rate_min_queries = 50;
        let mut st = Stats::new(100, a.clone());
        let c = ip("10.0.0.9");
        let mut found = vec![];
        for m in 0..60 {
            for _ in 0..5 {
                found.extend(st.record(c, "x.com", false, m * MIN));
            }
        }
        assert!(found.is_empty());
        for _ in 0..200 {
            found.extend(st.record(c, "x.com", false, 60 * MIN));
        }
        found.extend(st.record(c, "x.com", false, 61 * MIN));
        assert!(matches!(found.as_slice(), [Anomaly::RateSpike { last_minute: 200, .. }]), "{found:?}");
        for _ in 0..300 {
            assert!(st.record(c, "x.com", false, 61 * MIN).is_empty());
        }
        assert!(st.record(c, "x.com", false, 62 * MIN).is_empty(), "cooldown");
        a.allow_clients = vec!["10.0.0.0/8".into()];
        let mut st = Stats::new(100, a);
        for _ in 0..500 {
            st.record(c, "x.com", false, 0);
        }
        assert!(st.record(c, "x.com", false, MIN).is_empty(), "allow-listed");
    }

    #[test]
    fn new_domain_burst_and_warmup() {
        let mut a = quiet();
        a.new_domains_per_minute = 20;
        let c = ip("192.168.1.77");
        let mut st = Stats::new(100, a.clone());
        for i in 0..25 {
            st.record(c, &format!("t{i}.iot-cloud.example"), false, 3 * MIN);
        }
        match st.record(c, "x.com", false, 4 * MIN).as_slice() {
            [Anomaly::NewDomains { count: 25, examples, .. }] => assert_eq!(examples.len(), 5),
            o => panic!("{o:?}"),
        }
        a.warmup_secs = 3600;
        let mut st = Stats::new(100, a);
        for i in 0..25 {
            st.record(c, &format!("t{i}.iot-cloud.example"), false, 3 * MIN);
        }
        assert!(st.record(c, "x.com", false, 4 * MIN).is_empty());
    }

    #[test]
    fn bounded_clients_and_decay() {
        let mut st = Stats::new(32, quiet());
        for i in 0..1000u32 {
            st.record(IpAddr::from((0x0a00_0000 + i).to_be_bytes()), "a.com", false, i as u64 * 1000);
        }
        assert_eq!(st.len(), 32);
        let c = ip("192.168.9.9");
        for _ in 0..8 {
            st.record(c, "a.com", false, 0);
        }
        st.record(c, "b.com", false, 120 * MIN);
        assert_eq!(st.report(Some(c), 1440, 5)[0].top_domains[0], ("a.com".into(), 2));
    }

    #[test]
    fn helpers() {
        assert_eq!(parse_since("1h"), Some(60));
        assert_eq!(parse_since("30"), Some(30));
        assert_eq!(parse_since("2d"), Some(2880));
        assert_eq!(parse_since("x"), None);
        assert_eq!(parse_since("999999999999999999d"), None);
        assert_eq!(parse_since("999999999999999999h"), None);
        assert!(Net::parse("10.0.0.0/8").unwrap().contains(&ip("10.9.9.9")));
        assert!(!Net::parse("10.0.0.1").unwrap().contains(&ip("10.0.0.2")));
        assert!(Net::parse("fd00::/8").unwrap().contains(&ip("fd12::1")));
        assert!(Net::parse("10.0.0.0/33").is_none());
        assert!(Net::parse("fd00::/129").is_none());
    }

    #[test]
    fn allow_clients_rejects_invalid_cidrs() {
        let mut a = quiet();
        a.allow_clients = vec!["10.0.0.0/8".into(), "not-a-cidr".into()];
        let err = Stats::try_new(100, a).err().unwrap();
        assert!(err.contains("not-a-cidr"), "{err}");

        let mut a = quiet();
        a.allow_clients = vec!["192.168.1.0/33".into()];
        assert!(Stats::try_new(100, a).is_err());
    }

    #[test]
    fn one_shot_burst_detected_when_client_goes_quiet() {
        let mut a = quiet();
        a.new_domains_per_minute = 20;
        a.rate_min_queries = 50;
        let mut st = Stats::new(100, a);
        let burster = ip("192.168.1.50");
        let other = ip("192.168.1.51");
        // Burster fires 60 distinct domains in minute 5, then goes completely silent.
        for i in 0..60 {
            assert!(st.record(burster, &format!("d{i}.burst.example"), false, 5 * MIN).is_empty());
        }
        // In minute 6, a completely different client sends a single query -> sweep catches burster!
        let found = st.record(other, "ok.example", false, 6 * MIN);
        assert!(found.iter().any(|x| matches!(x, Anomaly::RateSpike { client, last_minute: 60, .. } if client == "192.168.1.50")), "{found:?}");
        assert!(found.iter().any(|x| matches!(x, Anomaly::NewDomains { client, count: 60, .. } if client == "192.168.1.50")), "{found:?}");
        // Minute 7: burster stays silent -> must not double-alert for minute 5.
        assert!(st.record(other, "ok.example", false, 7 * MIN).is_empty());
        // If burster returns in minute 8, minute 5 was already checked so no duplicate alert.
        assert!(st.record(burster, "ok.example", false, 8 * MIN).is_empty());
    }
}

#[cfg(test)]
mod perf {
    /// `cargo test --release perf -- --ignored --nocapture`: native cost of one `record`.
    #[test]
    #[ignore]
    fn record_cost() {
        let mut st = super::Stats::new(1024, super::AlertCfg::default());
        let names: Vec<String> = (0..5000).map(|i| format!("host{i}.example.com")).collect();
        let n = 2_000_000u64;
        let t = std::time::Instant::now();
        for i in 0..n {
            let ip = std::net::IpAddr::from([192, 168, 1, (i % 200) as u8]);
            st.record(ip, &names[(i as usize * 7919) % names.len()], i % 10 == 0, i / 50);
        }
        let ns = t.elapsed().as_nanos() as f64 / n as f64;
        println!("record: {ns:.0} ns/event, {} clients", st.len());
    }
}
