//! Per-upstream ring of the most recent failures (`GET /api/v1/upstreams/{label}/failures`).
//!
//! Written only on the failure path (transport error, timeout, SERVFAIL/REFUSED answer), so the
//! success path pays nothing beyond an rcode comparison.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, ResponseCode};
use schemars::JsonSchema;
use serde::Serialize;

/// Failures kept per upstream.
pub const CAPACITY: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// Transport / protocol error (connect, decode, TLS, ...).
    Error,
    /// No answer within `upstream.timeout_ms`.
    Timeout,
    /// The upstream answered SERVFAIL.
    Servfail,
    /// The upstream answered REFUSED.
    Refused,
}

/// One failed upstream exchange.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Failure {
    /// Unix milliseconds.
    pub ts: u64,
    pub qname: String,
    pub qtype: String,
    /// Client that triggered the query, when known (`null` for prefetch / refresh).
    pub client: Option<String>,
    pub kind: FailureKind,
    pub message: String,
    /// Response code for `servfail` / `refused`.
    pub rcode: Option<u16>,
    pub elapsed_ms: f64,
}

#[derive(Default)]
pub struct FailureLog {
    rings: Mutex<HashMap<String, VecDeque<Failure>>>,
}

pub fn log() -> &'static FailureLog {
    static L: OnceLock<FailureLog> = OnceLock::new();
    L.get_or_init(FailureLog::default)
}

/// Failure kind for an upstream answer, `None` for a usable answer (the ok path).
#[inline]
pub fn answer_failure(resp: &Message) -> Option<FailureKind> {
    match resp.metadata.response_code {
        ResponseCode::ServFail => Some(FailureKind::Servfail),
        ResponseCode::Refused => Some(FailureKind::Refused),
        _ => None,
    }
}

impl FailureLog {
    pub fn record(
        &self,
        label: &str,
        req: &Message,
        kind: FailureKind,
        message: String,
        rcode: Option<u16>,
        elapsed: Duration,
    ) {
        let q = req.queries.first();
        let f = Failure {
            ts: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            qname: q.map(|q| q.name.to_ascii()).unwrap_or_default(),
            qtype: q.map(|q| q.query_type.to_string()).unwrap_or_default(),
            client: None,
            kind,
            message,
            rcode,
            elapsed_ms: (elapsed.as_secs_f64() * 1e4).round() / 10.0,
        };
        let mut m = self.rings.lock().unwrap();
        let ring = match m.get_mut(label) {
            Some(r) => r,
            None => m
                .entry(label.to_string())
                .or_insert_with(|| VecDeque::with_capacity(CAPACITY)),
        };
        if ring.len() == CAPACITY {
            ring.pop_front();
        }
        ring.push_back(f);
    }

    /// Newest first.
    pub fn recent(&self, label: &str) -> Vec<Failure> {
        self.rings
            .lock()
            .unwrap()
            .get(label)
            .map(|r| r.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    /// Clear recorded failures for an upstream label.
    pub fn clear(&self, label: &str) {
        self.rings.lock().unwrap().remove(label);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RecordType};

    fn req(name: &str) -> Message {
        let mut m = Message::query();
        m.add_query(Query::query(
            Name::from_ascii(name).unwrap(),
            RecordType::AAAA,
        ));
        m
    }

    #[test]
    fn ring_is_bounded_and_newest_first() {
        let l = FailureLog::default();
        for i in 0..(CAPACITY + 7) {
            l.record(
                "udp://x:53",
                &req(&format!("n{i}.test.")),
                FailureKind::Timeout,
                "timeout".into(),
                None,
                Duration::from_millis(1500),
            );
        }
        let r = l.recent("udp://x:53");
        assert_eq!(r.len(), CAPACITY);
        assert_eq!(r[0].qname, format!("n{}.test.", CAPACITY + 6));
        assert_eq!(r[CAPACITY - 1].qname, "n7.test.");
        assert_eq!(r[0].qtype, "AAAA");
        assert_eq!(r[0].elapsed_ms, 1500.0);
        assert!(l.recent("udp://other:53").is_empty());
    }

    #[test]
    fn classifies_answers() {
        let mut m = req("a.test.");
        assert_eq!(answer_failure(&m), None);
        m.metadata.response_code = ResponseCode::NXDomain;
        assert_eq!(answer_failure(&m), None);
        m.metadata.response_code = ResponseCode::ServFail;
        assert_eq!(answer_failure(&m), Some(FailureKind::Servfail));
        m.metadata.response_code = ResponseCode::Refused;
        assert_eq!(answer_failure(&m), Some(FailureKind::Refused));
        let v = serde_json::to_value(FailureKind::Servfail).unwrap();
        assert_eq!(v, "servfail");
    }
}
