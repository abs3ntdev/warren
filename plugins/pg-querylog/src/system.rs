//! Write policy for host-tagged system queries. Partition once, before connecting or retrying.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use serde::{Deserialize, Serialize};
use warren_plugin_sdk::{TAG_SYSTEM, TaggedEvent};

use crate::{pg::Conn, query};

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    All,
    Sample,
    Errors,
    Aggregate,
    Off,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub mode: Mode,
    pub sample_percent: u8,
    slow_ms: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::All,
            sample_percent: 10,
            slow_ms: 1000,
        }
    }
}

#[derive(Default, Serialize)]
struct Minute {
    total: u64,
    latency_sum_us: u64,
    latency_max_us: u32,
}

pub struct Batch {
    raw: Vec<TaggedEvent>,
    minutes: BTreeMap<u64, Minute>,
    pub system_raw: u64,
    pub skipped: u64,
    pub aggregated: u64,
}

impl Batch {
    pub fn new(mut events: Vec<TaggedEvent>, policy: Policy) -> Self {
        let mut minutes = BTreeMap::<u64, Minute>::new();
        let (mut system_raw, mut skipped, mut aggregated) = (0, 0, 0);
        events.retain(|tagged| {
            if tagged.tags & TAG_SYSTEM == 0 {
                return true;
            }
            let e = &tagged.event;
            let error = || e.rcode != Some(0) || e.decision.ends_with(":servfail");
            let slow = || policy.slow_ms != 0 && e.latency_us / 1000 >= policy.slow_ms;
            let keep = match policy.mode {
                Mode::All => true,
                Mode::Off => false,
                Mode::Errors => error(),
                Mode::Sample | Mode::Aggregate if error() || slow() => true,
                Mode::Sample => {
                    // Replays of the same event make the same decision, independent of batching.
                    let mut hash = DefaultHasher::new();
                    (e.timestamp_ms, &e.client, &e.name, e.qtype, e.latency_us).hash(&mut hash);
                    hash.finish() % 100 < u64::from(policy.sample_percent)
                }
                Mode::Aggregate => {
                    let minute = minutes.entry(e.timestamp_ms / 60_000).or_default();
                    minute.total += 1;
                    minute.latency_sum_us += u64::from(e.latency_us);
                    minute.latency_max_us = minute.latency_max_us.max(e.latency_us);
                    aggregated += 1;
                    return false;
                }
            };
            if keep {
                system_raw += 1;
            } else {
                skipped += 1;
            }
            keep
        });
        Self {
            raw: events,
            minutes,
            system_raw,
            skipped,
            aggregated,
        }
    }

    pub fn raw_count(&self) -> u64 {
        self.raw.len() as u64
    }

    pub fn write(&self, c: &mut Conn, table: &str) -> Result<(), String> {
        if self.minutes.is_empty() {
            return query::insert(c, table, &self.raw);
        }
        // A single upsert is already atomic. For mixed batches cover every raw chunk too.
        // Conn marks SQL/protocol failures broken; with_conn drops it, rolling back on error.
        let minutes = serde_json::to_string(&self.minutes).map_err(|e| e.to_string())?;
        if !self.raw.is_empty() {
            c.query("BEGIN")?;
            query::insert(c, table, &self.raw)?;
        }
        c.query_params(
            &format!(
                "INSERT INTO {table}_system_minutes AS m (ts, total, latency_sum_us, latency_max_us)
                 SELECT to_timestamp(key::bigint * 60), (value->>'total')::bigint,
                        (value->>'latency_sum_us')::bigint, (value->>'latency_max_us')::bigint
                 FROM json_each($1::json) ORDER BY 1
                 ON CONFLICT (ts) DO UPDATE SET total = m.total + excluded.total,
                     latency_sum_us = m.latency_sum_us + excluded.latency_sum_us,
                     latency_max_us = greatest(m.latency_max_us, excluded.latency_max_us)"
            ),
            &[Some(minutes)],
        )?;
        if !self.raw.is_empty() {
            c.query("COMMIT")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use warren_plugin_sdk::{QueryEvent, TAG_SEARCH_LEAK};

    fn event(timestamp_ms: u64, latency_us: u32, rcode: Option<u16>) -> TaggedEvent {
        TaggedEvent {
            tags: TAG_SYSTEM,
            event: QueryEvent {
                timestamp_ms,
                latency_us,
                rcode,
                client: "127.0.0.1".into(),
                name: "probe.test".into(),
                qtype: 1,
                answers: vec![],
                decision: "upstream:answer".into(),
                rule: None,
                group: None,
            },
        }
    }

    #[test]
    fn exact_boundaries_and_drops() {
        let mut leak = event(1, 1, Some(0));
        leak.tags = TAG_SEARCH_LEAK;
        let events = vec![
            leak,
            event(59_999, 999_999, Some(0)),
            event(60_000, 42, Some(0)),
            event(60_001, 1_000_000, Some(0)),
            event(60_002, 1, None),
            event(60_003, 2, Some(2)),
            event(60_004, 3, Some(5)),
        ];
        let raw_times = |b: &Batch| b.raw.iter().map(|e| e.event.timestamp_ms).collect::<Vec<_>>();
        let default = Batch::new(events.clone(), Policy::default());
        assert_eq!(raw_times(&default), [1, 59_999, 60_000, 60_001, 60_002, 60_003, 60_004]);
        for mode in [Mode::Sample, Mode::Aggregate] {
            let batch = Batch::new(
                events.clone(),
                Policy {
                    mode,
                    sample_percent: 0,
                    ..Policy::default()
                },
            );
            assert_eq!(raw_times(&batch), [1, 60_001, 60_002, 60_003, 60_004]);
            if mode == Mode::Aggregate {
                assert_eq!(batch.minutes[&0].latency_sum_us, 999_999);
                assert_eq!(batch.minutes[&1].latency_sum_us, 42);
            }
        }
        let disabled = Batch::new(
            events,
            Policy {
                mode: Mode::Sample,
                sample_percent: 0,
                slow_ms: 0,
            },
        );
        assert_eq!(raw_times(&disabled), [1, 60_002, 60_003, 60_004]);
    }

    #[test]
    fn sampling_is_repeatable_across_rebatched_probes() {
        let probes: Vec<_> = (0..2000).map(|i| event(i * 1000, 1, Some(0))).collect();
        let sample = |percent, size| {
            probes
                .chunks(size)
                .flat_map(|chunk| {
                    let policy = Policy {
                        mode: Mode::Sample,
                        sample_percent: percent,
                        ..Policy::default()
                    };
                    Batch::new(chunk.to_vec(), policy).raw.into_iter().map(|e| e.event.timestamp_ms)
                })
                .collect::<Vec<_>>()
        };
        let kept = sample(25, 2000);
        assert!((400..600).contains(&kept.len()));
        assert_eq!(kept, sample(25, 37));
        assert_eq!(sample(100, 100).len(), probes.len());
    }
}
