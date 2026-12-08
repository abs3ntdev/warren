//! Per-client sliding-window burst detection, bounded recent-findings ring buffer,
//! alert rate limiting, and `control` method handlers (pure Rust, natively unit-testable).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::Cfg;
use crate::detector::{Category, Detector, QTYPE_NULL, QTYPE_TXT, is_txt_or_null};

const WINDOW_SECS: usize = 60;
const EMPTY_SEC: u64 = u64::MAX;
const BURST_DEBOUNCE_MS: u64 = 60_000;
const MAX_CLIENT_SCORES_RETURNED: usize = 20;

/// One recorded threat finding returned by `control.call("events", ...)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ThreatEvent {
    pub ts_ms: u64,
    pub client: String,
    pub domain: String,
    pub qtype: u16,
    pub category: Category,
    pub score: f64,
    pub reason: String,
}

/// Summary of a tracked client's recent threat activity for `control.call("stats", ...)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClientScore {
    pub client: String,
    pub score: f64,
    pub findings: u64,
    pub high_entropy_per_min: u32,
    pub txt_per_min: u32,
    pub last_seen_ms: u64,
}

/// Alert to forward to `host::alert` (decoupled from WASM host imports for native unit tests).
#[derive(Debug, Clone, PartialEq)]
pub struct AlertNotification {
    pub category: Category,
    pub title: String,
    pub body: String,
    pub high_priority: bool,
}

/// Side effects produced by recording one query event.
#[derive(Debug, Default)]
pub struct RecordOutcome {
    pub findings: Vec<ThreatEvent>,
    pub alerts: Vec<AlertNotification>,
    pub counter_bumps: Vec<Category>,
}

#[derive(Debug, Clone, Copy)]
struct SecBucket {
    sec: u64,
    high_entropy: u32,
    txt_null: u32,
}

impl Default for SecBucket {
    fn default() -> Self {
        Self {
            sec: EMPTY_SEC,
            high_entropy: 0,
            txt_null: 0,
        }
    }
}

#[derive(Debug, Clone)]
struct ClientState {
    buckets: [SecBucket; WINDOW_SECS],
    last_seen_ms: u64,
    findings: u64,
    risk_score: f64,
    last_alert_ms: [Option<u64>; 4],
    last_tunnel_burst_ms: Option<u64>,
    last_txt_burst_ms: Option<u64>,
}

impl Default for ClientState {
    fn default() -> Self {
        Self {
            buckets: [SecBucket::default(); WINDOW_SECS],
            last_seen_ms: 0,
            findings: 0,
            risk_score: 0.0,
            last_alert_ms: [None; 4],
            last_tunnel_burst_ms: None,
            last_txt_burst_ms: None,
        }
    }
}

impl ClientState {
    fn add_sample(&mut self, ts_ms: u64, is_high_entropy: bool, is_txt: bool) {
        self.last_seen_ms = self.last_seen_ms.max(ts_ms);
        let sec = ts_ms / 1000;
        let idx = (sec % WINDOW_SECS as u64) as usize;
        if self.buckets[idx].sec != sec {
            self.buckets[idx] = SecBucket {
                sec,
                high_entropy: 0,
                txt_null: 0,
            };
        }
        if is_high_entropy {
            self.buckets[idx].high_entropy = self.buckets[idx].high_entropy.saturating_add(1);
        }
        if is_txt {
            self.buckets[idx].txt_null = self.buckets[idx].txt_null.saturating_add(1);
        }
    }

    /// Sum `(high_entropy, txt_null)` queries in the 60s sliding window ending at `now_sec`.
    fn window_counts(&self, now_sec: u64) -> (u32, u32) {
        let mut he = 0u32;
        let mut txt = 0u32;
        for b in &self.buckets {
            if b.sec != EMPTY_SEC && b.sec <= now_sec && now_sec - b.sec < WINDOW_SECS as u64 {
                he = he.saturating_add(b.high_entropy);
                txt = txt.saturating_add(b.txt_null);
            }
        }
        (he, txt)
    }

    fn allow_alert(&mut self, cat: Category, ts_ms: u64, cooldown_secs: u64) -> bool {
        let slot = &mut self.last_alert_ms[cat.index()];
        let cooldown_ms = cooldown_secs.saturating_mul(1000);
        let ok = slot.is_none_or(|prev| ts_ms.saturating_sub(prev) >= cooldown_ms);
        if ok {
            *slot = Some(ts_ms);
        }
        ok
    }
}

/// Stateful threat-intel engine used by `query-log`, `request-block`, and `control`.
pub struct Engine {
    pub detector: Detector,
    clients: HashMap<IpAddr, ClientState>,
    events: VecDeque<ThreatEvent>,
    totals: [u64; 4],
    events_processed: u64,
    alerts_sent: u64,
    system_skipped: u64,
    latest_ts_ms: u64,
}

impl Engine {
    pub fn try_new(cfg: Cfg) -> Result<Self, String> {
        let cap = cfg.max_events.min(512);
        let detector = Detector::try_new(cfg)?;
        Ok(Self {
            detector,
            clients: HashMap::new(),
            events: VecDeque::with_capacity(cap),
            totals: [0; 4],
            events_processed: 0,
            alerts_sent: 0,
            system_skipped: 0,
            latest_ts_ms: 0,
        })
    }

    pub fn cfg(&self) -> &Cfg {
        &self.detector.cfg
    }

    /// Process one query log entry off the hot path.
    pub fn record_query(
        &mut self,
        ts_ms: u64,
        client_str: &str,
        domain: &str,
        qtype: u16,
        is_system: bool,
    ) -> RecordOutcome {
        let mut out = RecordOutcome::default();
        if is_system && !self.cfg().include_system {
            self.system_skipped += 1;
            return out;
        }
        if domain.is_empty() {
            return out;
        }
        self.events_processed += 1;
        self.latest_ts_ms = self.latest_ts_ms.max(ts_ms);

        let Ok(ip) = client_str.parse::<IpAddr>() else {
            return out;
        };
        if self.detector.is_client_ip_allowed(&ip) {
            return out;
        }

        let res = self.detector.evaluate(domain, qtype);
        let is_he = !res.exempt
            && (res.high_entropy_signal
                || matches!(res.category, Some(Category::Tunneling | Category::Dga)));
        let is_txt = !res.exempt && is_txt_or_null(qtype);

        // Ensure client slot exists (evicting least-recently-seen client when at capacity).
        if !self.clients.contains_key(&ip)
            && self.clients.len() >= self.cfg().max_clients
            && let Some((&evict_ip, _)) = self.clients.iter().min_by_key(|(_, st)| st.last_seen_ms)
        {
            self.clients.remove(&evict_ip);
        }
        let tunnel_qpm = self.cfg().tunnel_queries_per_min;
        let txt_qpm = self.cfg().txt_queries_per_min;
        let c = self.clients.entry(ip).or_default();
        c.add_sample(ts_ms, is_he, is_txt);
        let now_sec = ts_ms / 1000;
        let (he_60s, txt_60s) = c.window_counts(now_sec);

        let tunnel_burst = !res.exempt
            && tunnel_qpm > 0
            && he_60s > tunnel_qpm
            && c.last_tunnel_burst_ms
                .is_none_or(|prev| ts_ms.saturating_sub(prev) >= BURST_DEBOUNCE_MS);
        if tunnel_burst {
            c.last_tunnel_burst_ms = Some(ts_ms);
        }

        let txt_burst = !res.exempt
            && txt_qpm > 0
            && txt_60s > txt_qpm
            && c.last_txt_burst_ms
                .is_none_or(|prev| ts_ms.saturating_sub(prev) >= BURST_DEBOUNCE_MS);
        if txt_burst {
            c.last_txt_burst_ms = Some(ts_ms);
        }

        // Emit per-domain finding if flagged.
        if let Some(cat) = res.category {
            let reason = res.reasons.join("; ");
            let ev = ThreatEvent {
                ts_ms,
                client: ip.to_string(),
                domain: res.domain.clone(),
                qtype,
                category: cat,
                score: res.score,
                reason,
            };
            self.push_finding(ip, ev, &mut out);
        }

        // Emit per-client high-entropy tunneling burst finding.
        if tunnel_burst {
            let ev = ThreatEvent {
                ts_ms,
                client: ip.to_string(),
                domain: res.domain.clone(),
                qtype,
                category: Category::Tunneling,
                score: 0.95,
                reason: format!(
                    "high-entropy query burst: {he_60s} queries/min exceeds threshold {tunnel_qpm}"
                ),
            };
            self.push_finding(ip, ev, &mut out);
        }

        // Emit per-client TXT/NULL tunneling burst finding.
        if txt_burst {
            let ev = ThreatEvent {
                ts_ms,
                client: ip.to_string(),
                domain: res.domain,
                qtype,
                category: Category::Tunneling,
                score: 0.92,
                reason: format!(
                    "TXT/NULL query burst: {txt_60s} queries/min exceeds threshold {txt_qpm}"
                ),
            };
            self.push_finding(ip, ev, &mut out);
        }

        out
    }

    fn push_finding(&mut self, ip: IpAddr, ev: ThreatEvent, out: &mut RecordOutcome) {
        let cat = ev.category;
        self.totals[cat.index()] += 1;
        out.counter_bumps.push(cat);

        let cooldown = self.cfg().alert_cooldown_secs;
        let should_alert = if let Some(c) = self.clients.get_mut(&ip) {
            c.findings += 1;
            if ev.score > c.risk_score {
                c.risk_score = ev.score;
            }
            c.allow_alert(cat, ev.ts_ms, cooldown)
        } else {
            false
        };

        if should_alert {
            self.alerts_sent += 1;
            out.alerts.push(AlertNotification {
                category: cat,
                title: format!("Threat detected ({}) from {}", cat.as_str(), ev.client),
                body: format!(
                    "Domain: {} (qtype {})\nScore: {:.2}\nReason: {}",
                    ev.domain, ev.qtype, ev.score, ev.reason
                ),
                high_priority: !matches!(cat, Category::HighRiskTld),
            });
        }

        let max_events = self.cfg().max_events;
        self.events.push_back(ev.clone());
        while self.events.len() > max_events {
            self.events.pop_front();
        }
        out.findings.push(ev);
    }

    /// Return recent events newest-first with optional filters.
    pub fn query_events(
        &self,
        limit: usize,
        category: Option<Category>,
        client: Option<&str>,
    ) -> Vec<ThreatEvent> {
        self.events
            .iter()
            .rev()
            .filter(|e| {
                category.is_none_or(|c| e.category == c) && client.is_none_or(|cl| e.client == cl)
            })
            .take(limit)
            .cloned()
            .collect()
    }

    /// Build `stats` control response.
    pub fn stats_json(&self) -> Value {
        let now_sec = self.latest_ts_ms / 1000;
        let mut scores: Vec<ClientScore> = self
            .clients
            .iter()
            .filter_map(|(ip, st)| {
                let (he, txt) = st.window_counts(now_sec);
                if st.findings == 0 && he == 0 && txt == 0 {
                    return None;
                }
                Some(ClientScore {
                    client: ip.to_string(),
                    score: st.risk_score,
                    findings: st.findings,
                    high_entropy_per_min: he,
                    txt_per_min: txt,
                    last_seen_ms: st.last_seen_ms,
                })
            })
            .collect();
        scores.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.findings.cmp(&a.findings))
                .then_with(|| a.client.cmp(&b.client))
        });
        scores.truncate(MAX_CLIENT_SCORES_RETURNED);

        let total: u64 = self.totals.iter().sum();
        json!({
            "mode": self.cfg().mode.as_str(),
            "totals": {
                "tunneling": self.totals[Category::Tunneling.index()],
                "dga": self.totals[Category::Dga.index()],
                "homograph": self.totals[Category::Homograph.index()],
                "high_risk_tld": self.totals[Category::HighRiskTld.index()],
                "total": total,
            },
            "active_clients": self.clients.len(),
            "active_client_scores": scores,
            "nrd_feeds": self.cfg().nrd_urls.len(),
            "events_processed": self.events_processed,
            "alerts_sent": self.alerts_sent,
            "stored_events": self.events.len(),
            "system_skipped": self.system_skipped,
        })
    }

    /// Handle `control.call(method, params)` JSON dispatch.
    pub fn control(&self, method: &str, params: &Value) -> Result<Value, String> {
        match method {
            "stats" => Ok(self.stats_json()),
            "events" => {
                let limit = parse_u64(params, "limit").unwrap_or(50).min(1000) as usize;
                let category = match param_str(params, "category") {
                    None => None,
                    Some(s) => Some(Category::parse(s).ok_or_else(|| {
                        format!("unknown category {s:?} (tunneling, dga, homograph, high_risk_tld)")
                    })?),
                };
                let client = match param_str(params, "client") {
                    None => None,
                    Some(s) => {
                        let ip: IpAddr = s.parse().map_err(|_| format!("bad client ip {s:?}"))?;
                        Some(ip.to_string())
                    }
                };
                let rows = self.query_events(limit, category, client.as_deref());
                Ok(json!({
                    "events": rows,
                    "total": self.events.len(),
                }))
            }
            "check" => {
                let domain = param_str(params, "domain")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "missing required parameter 'domain'".to_string())?;
                let qtype = parse_qtype(params)?;
                let res = self.detector.evaluate(domain, qtype);
                Ok(json!({
                    "domain": res.domain,
                    "flagged": res.flagged,
                    "category": res.category,
                    "entropy": res.entropy,
                    "score": res.score,
                    "reasons": res.reasons,
                }))
            }
            other => Err(format!("unknown method {other} (stats, events, check)")),
        }
    }
}

fn param<'a>(p: &'a Value, k: &str) -> Option<&'a Value> {
    p.get(k).filter(|v| !v.is_null())
}

fn param_str<'a>(p: &'a Value, k: &str) -> Option<&'a str> {
    param(p, k)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn parse_u64(p: &Value, k: &str) -> Option<u64> {
    param(p, k).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    })
}

fn parse_qtype(p: &Value) -> Result<u16, String> {
    let Some(v) = param(p, "qtype") else {
        return Ok(1);
    };
    if let Some(n) = v.as_u64() {
        return u16::try_from(n).map_err(|_| format!("qtype out of range: {n}"));
    }
    if let Some(s) = v.as_str() {
        if let Ok(n) = s.trim().parse::<u16>() {
            return Ok(n);
        }
        return match s.trim().to_ascii_uppercase().as_str() {
            "A" => Ok(1),
            "NS" => Ok(2),
            "CNAME" => Ok(5),
            "SOA" => Ok(6),
            "NULL" => Ok(QTYPE_NULL),
            "PTR" => Ok(12),
            "MX" => Ok(15),
            "TXT" => Ok(QTYPE_TXT),
            "AAAA" => Ok(28),
            "SRV" => Ok(33),
            "SVCB" => Ok(64),
            "HTTPS" => Ok(65),
            _ => Err(format!("unknown qtype {s:?}")),
        };
    }
    Err(format!("bad qtype {v}"))
}
