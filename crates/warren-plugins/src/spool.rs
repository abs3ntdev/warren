//! On-disk spool for `query-log` batches the plugin rejected (e.g. its database is down).
//!
//! A failed `batch` is appended to `state_dir/plugins/<name>/log-spool.jsonl` (one event per
//! line) instead of being dropped. The file is capped at `hooks.log.spool_max_mb`; over the cap
//! the oldest events are dropped (counted as `spool_full`). The drain task replays the spool,
//! oldest first, before any new batch and every `hooks.log.spool_retry_secs` while it is
//! non-empty, so rows arrive in order once the plugin recovers. Off the query path entirely.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

use serde::{Deserialize, Serialize};

use super::hot::ex::query_log::QueryEvent;

/// Serializable mirror of [`QueryEvent`] plus its tags.
#[derive(Serialize, Deserialize)]
struct Line {
    t: u64,
    c: String,
    n: String,
    q: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    r: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    a: Vec<String>,
    d: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ru: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    g: Option<String>,
    l: u32,
    #[serde(default)]
    tg: u32,
}

impl Line {
    fn from(e: &QueryEvent, tags: u32) -> Self {
        Self {
            t: e.timestamp_ms,
            c: e.client.clone(),
            n: e.name.clone(),
            q: e.qtype,
            r: e.rcode,
            a: e.answers.clone(),
            d: e.decision.clone(),
            ru: e.rule.clone(),
            g: e.group.clone(),
            l: e.latency_us,
            tg: tags,
        }
    }
    fn into_event(self) -> (QueryEvent, u32) {
        (
            QueryEvent {
                timestamp_ms: self.t,
                client: self.c,
                name: self.n,
                qtype: self.q,
                rcode: self.r,
                answers: self.a,
                decision: self.d,
                rule: self.ru,
                group: self.g,
                latency_us: self.l,
            },
            self.tg,
        )
    }
}

/// Spool state shown in `/status` (`log_spool.<plugin>`).
#[derive(Debug, Clone, Default, Serialize, schemars::JsonSchema)]
pub struct SpoolStatus {
    /// Events waiting for replay.
    pub events: u64,
    pub bytes: u64,
    pub max_bytes: u64,
    /// Totals since start.
    pub spooled: u64,
    /// Events acknowledged by the guest and removed from disk.
    pub replayed: u64,
    pub replay_attempts: u64,
    pub replay_failed_batches: u64,
    pub replay_failed_events: u64,
    /// Unix ms of the last successful replay delivery, not the event time.
    pub last_replay_success_ms: Option<u64>,
    /// Acknowledged events left on disk after checkpoint failure or cancellation.
    pub replay_risk_events: u64,
    /// Unreadable JSON lines discarded, never submitted to the guest.
    pub invalid_dropped: u64,
    /// Oldest events dropped because the spool was full.
    pub dropped: u64,
    /// Unix ms of the oldest pending event.
    pub oldest_ms: Option<u64>,
    pub last_error: Option<String>,
}

static STATUS: LazyLock<Mutex<BTreeMap<String, SpoolStatus>>> = LazyLock::new(Default::default);

/// Per-plugin spool status (plugins with a spool only).
pub fn statuses() -> BTreeMap<String, SpoolStatus> {
    STATUS.lock().unwrap().clone()
}

/// Remove a plugin's spool status (called when the plugin is unloaded/removed).
pub fn remove(plugin: &str) {
    STATUS.lock().unwrap().remove(plugin);
    warren_observability::metrics::global().plugin_spool(plugin, 0, 0);
}

pub struct Spool {
    plugin: String,
    path: PathBuf,
    max_bytes: u64,
    /// Pending event count and file size (kept in sync with the file).
    events: u64,
    bytes: u64,
    oldest_ms: Option<u64>,
}

// One checkpoint per replay pass. A cancelled pass can leave acknowledged chunks
// on disk, just like a failed rename. These are at risk, not known duplicates.
struct Checkpoint<'a> {
    plugin: &'a str,
    acknowledged: u64,
}

impl Drop for Checkpoint<'_> {
    fn drop(&mut self) {
        if self.acknowledged > 0 {
            if let Some(st) = STATUS.lock().unwrap().get_mut(self.plugin) {
                st.replay_risk_events += self.acknowledged;
            }
            super::runtime::record_counter(
                self.plugin,
                "log_spool_replay_risk_events",
                &[],
                self.acknowledged,
            );
        }
    }
}

impl Spool {
    /// Opens (and recovers the counts of) an existing spool file.
    pub fn open(plugin: &str, path: PathBuf, max_bytes: u64) -> Self {
        let mut s = Self {
            plugin: plugin.into(),
            path,
            max_bytes,
            events: 0,
            bytes: 0,
            oldest_ms: None,
        };
        if let Ok(f) = std::fs::File::open(&s.path) {
            for l in std::io::BufReader::new(f).lines().map_while(Result::ok) {
                if s.oldest_ms.is_none() {
                    s.oldest_ms = serde_json::from_str::<Line>(&l).ok().map(|x| x.t);
                }
                s.events += 1;
                s.bytes += l.len() as u64 + 1;
            }
            if s.events > 0 {
                tracing::info!(target: "warren::plugin", plugin = %plugin, "query-log spool has {} events pending replay", s.events);
            }
        }
        s.publish(|_| {});
        s
    }

    pub fn is_empty(&self) -> bool {
        self.events == 0
    }

    fn publish(&self, f: impl FnOnce(&mut SpoolStatus)) {
        let mut m = STATUS.lock().unwrap();
        let st = m.entry(self.plugin.clone()).or_default();
        st.events = self.events;
        st.bytes = self.bytes;
        st.max_bytes = self.max_bytes;
        st.oldest_ms = self.oldest_ms;
        f(st);
        warren_observability::metrics::global().plugin_spool(&self.plugin, self.events, self.bytes);
    }

    /// Append a failed batch; drops the oldest events beyond `max_bytes`.
    pub fn append(&mut self, batch: &[(QueryEvent, u32)], err: &str) -> std::io::Result<()> {
        self.append_iter(batch.iter().map(|(e, t)| (e, *t)), batch.len(), err)
    }

    /// Append a failed tagged batch without cloning events.
    pub(crate) fn append_tagged(
        &mut self,
        batch: &[super::hot::ex::query_log_ext::TaggedEvent],
        err: &str,
    ) -> std::io::Result<()> {
        self.append_iter(
            batch.iter().map(|te| (&te.event, te.tags)),
            batch.len(),
            err,
        )
    }

    fn append_iter<'a>(
        &mut self,
        iter: impl Iterator<Item = (&'a QueryEvent, u32)>,
        len: usize,
        err: &str,
    ) -> std::io::Result<()> {
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let mut buf = Vec::with_capacity(len * 160);
        let mut first_ts = None;
        for (e, t) in iter {
            if first_ts.is_none() {
                first_ts = Some(e.timestamp_ms);
            }
            serde_json::to_writer(&mut buf, &Line::from(e, t)).map_err(std::io::Error::other)?;
            buf.push(b'\n');
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(&buf)?;
        self.events += len as u64;
        self.bytes += buf.len() as u64;
        if self.oldest_ms.is_none() {
            self.oldest_ms = first_ts;
        }
        let dropped = if self.bytes > self.max_bytes {
            self.trim()?
        } else {
            0
        };
        if dropped > 0 {
            tracing::warn!(target: "warren::plugin", plugin = %self.plugin, "query-log spool full ({} bytes): dropped {dropped} oldest events", self.max_bytes);
            warren_observability::metrics::global().plugin_log_spool_dropped(&self.plugin, dropped);
        }
        warren_observability::metrics::global().plugin_log_spooled(&self.plugin, len as u64);
        let err = err.to_string();
        self.publish(|s| {
            s.spooled += len as u64;
            s.dropped += dropped;
            s.last_error = Some(err);
        });
        Ok(())
    }

    /// Keep the newest lines that fit in 90% of the cap (hysteresis). Returns lines dropped.
    fn trim(&mut self) -> std::io::Result<u64> {
        let lines = self.read_lines()?;
        let target = self.max_bytes * 9 / 10;
        let mut keep = 0u64;
        let mut start = lines.len();
        while start > 0 && keep + (lines[start - 1].len() as u64) < target {
            start -= 1;
            keep += lines[start].len() as u64 + 1;
        }
        self.rewrite(&lines[start..])?;
        Ok(start as u64)
    }

    fn read_lines(&self) -> std::io::Result<Vec<String>> {
        match std::fs::File::open(&self.path) {
            Ok(f) => std::io::BufReader::new(f).lines().collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e),
        }
    }

    fn rewrite(&mut self, lines: &[String]) -> std::io::Result<()> {
        if lines.is_empty() {
            if let Err(e) = std::fs::remove_file(&self.path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(e);
            }
        } else {
            let tmp = self.path.with_extension("jsonl.tmp");
            let mut f = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
            for l in lines {
                f.write_all(l.as_bytes())?;
                f.write_all(b"\n")?;
            }
            f.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            std::fs::rename(&tmp, &self.path)?;
        }
        self.events = lines.len() as u64;
        self.bytes = lines.iter().map(|l| l.len() as u64 + 1).sum();
        self.oldest_ms = lines
            .first()
            .and_then(|l| serde_json::from_str::<Line>(l).ok())
            .map(|x| x.t);
        Ok(())
    }

    /// Replay pending events in chunks of `chunk` through `send`, oldest first. Stops at the
    /// first failure and keeps the rest. Returns `Ok` when the spool is empty afterwards.
    pub async fn replay<F, Fut>(&mut self, chunk: usize, mut send: F) -> Result<(), String>
    where
        F: FnMut(Vec<(QueryEvent, u32)>) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<()>>,
    {
        if self.is_empty() {
            return Ok(());
        }
        let lines = self.read_lines().map_err(|e| {
            self.publish(|s| s.last_error = Some(e.to_string()));
            e.to_string()
        })?;
        let plugin = self.plugin.clone();
        let mut checkpoint = Checkpoint {
            plugin: &plugin,
            acknowledged: 0,
        };
        let mut done = 0usize;
        let mut res = Ok(());
        for c in lines.chunks(chunk.max(1)) {
            let batch: Vec<_> = c
                .iter()
                .filter_map(|l| serde_json::from_str::<Line>(l).ok())
                .map(Line::into_event)
                .collect();
            let n = batch.len() as u64;
            if n != 0 {
                super::runtime::record_counter(&plugin, "log_replay_attempts", &[], 1);
                self.publish(|s| s.replay_attempts += 1);
                if let Err(e) = send(batch).await {
                    self.publish(|s| {
                        s.replay_failed_batches += 1;
                        s.replay_failed_events += n;
                    });
                    super::runtime::record_counter(&plugin, "log_replay_failed_batches", &[], 1);
                    super::runtime::record_counter(&plugin, "log_replay_failed_events", &[], n);
                    res = Err(format!("{e:#}"));
                    break;
                }
                checkpoint.acknowledged += n;
                let now = super::bg::now_ms();
                self.publish(|s| s.last_replay_success_ms = Some(now));
                super::runtime::record_gauge(
                    &plugin,
                    "log_last_replay_success_ms",
                    &[],
                    now as f64,
                );
            }
            done += c.len();
        }
        if done > 0 || lines.is_empty() {
            self.rewrite(&lines[done..]).map_err(|e| {
                self.publish(|s| s.last_error = Some(e.to_string()));
                e.to_string()
            })?;
        }
        let replayed = std::mem::take(&mut checkpoint.acknowledged);
        let invalid = done as u64 - replayed;
        if invalid > 0 {
            super::runtime::record_counter(&plugin, "log_spool_invalid_dropped", &[], invalid);
        }
        if replayed > 0 {
            tracing::info!(target: "warren::plugin", plugin = %plugin, "query-log spool: replayed {replayed} events");
            warren_observability::metrics::global().plugin_log_replayed(&plugin, replayed);
        }
        let err = res.as_ref().err().cloned();
        self.publish(|s| {
            s.replayed += replayed;
            s.invalid_dropped += invalid;
            if err.is_some() {
                s.last_error = err;
            } else if self.events == 0 {
                s.last_error = None;
            }
        });
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(i: u64) -> (QueryEvent, u32) {
        (
            QueryEvent {
                timestamp_ms: i,
                client: "10.0.0.1".into(),
                name: format!("n{i}.test"),
                qtype: 1,
                rcode: Some(0),
                answers: vec!["1.2.3.4".into()],
                decision: "forwarder:allowed".into(),
                rule: None,
                group: Some("default".into()),
                latency_us: 5,
            },
            (i % 3) as u32,
        )
    }

    #[tokio::test]
    async fn spool_appends_caps_oldest_and_replays_in_order() {
        let dir = std::env::temp_dir().join(format!(
            "warren-spool-{}-{}",
            std::process::id(),
            super::super::bg::now_ms()
        ));
        let path = dir.join("log-spool.jsonl");
        let one = serde_json::to_vec(&Line::from(&ev(10).0, 1)).unwrap().len() as u64 + 1;
        let mut s = Spool::open("t", path.clone(), one * 10);
        s.append(&(0..6).map(ev).collect::<Vec<_>>(), "down")
            .unwrap();
        assert_eq!(s.events, 6);
        s.append(&(6..12).map(ev).collect::<Vec<_>>(), "down")
            .unwrap();
        // Over the cap: trimmed to <= 90% keeping the newest.
        assert!(s.bytes <= one * 9, "{} > {}", s.bytes, one * 9);
        let st = statuses()["t"].clone();
        assert!(st.dropped >= 3 && st.events + st.dropped == 12, "{st:?}");
        assert_eq!(st.last_error.as_deref(), Some("down"));
        let oldest = s.oldest_ms.unwrap();
        // Reopen recovers counts.
        let mut s = Spool::open("t", path.clone(), one * 10);
        assert_eq!(s.oldest_ms, Some(oldest));
        let pending = s.events;
        // First chunk ok, second fails: rest stays.
        let got: std::sync::Arc<Mutex<Vec<u64>>> = Default::default();
        let mut calls = 0;
        let g2 = got.clone();
        let r = s
            .replay(2, |b| {
                calls += 1;
                let ok = calls == 1;
                if ok {
                    g2.lock()
                        .unwrap()
                        .extend(b.iter().map(|(e, _)| e.timestamp_ms));
                }
                async move {
                    if ok {
                        Ok(())
                    } else {
                        Err(anyhow::anyhow!("still down"))
                    }
                }
            })
            .await;
        assert!(r.is_err());
        assert_eq!(s.events, pending - 2);
        assert_eq!(
            *got.lock().unwrap(),
            vec![oldest, oldest + 1],
            "oldest first"
        );
        let g3 = got.clone();
        s.replay(100, |b| {
            g3.lock().unwrap().extend(b.iter().map(|(e, t)| {
                assert_eq!(*t, (e.timestamp_ms % 3) as u32, "tags survive");
                e.timestamp_ms
            }));
            async { Ok(()) }
        })
        .await
        .unwrap();
        assert!(s.is_empty() && !path.exists());
        assert_eq!(*got.lock().unwrap(), (oldest..12).collect::<Vec<_>>());
        let st = serde_json::to_value(&statuses()["t"]).unwrap();
        assert_eq!(st["last_error"], serde_json::Value::Null);
        assert_eq!(st["replayed"], pending);
        assert_eq!(st["replay_attempts"], 3);
        assert_eq!(st["replay_failed_batches"], 1);
        assert_eq!(st["replay_failed_events"], 2);
        assert!(st["last_replay_success_ms"].is_u64());
        remove("t");
        assert!(!statuses().contains_key("t"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cancelled_replay_keeps_uncheckpointed_acknowledgements_at_risk() {
        let path = std::env::temp_dir().join(format!("warren-cancel-{}", std::process::id()));
        let mut spool = Spool::open("cancel", path.clone(), 4096);
        spool.append(&[ev(1), ev(2)], "down").unwrap();
        // Cancel while waiting on the second chunk, before the first is removed.
        let replay = spool.replay(1, |chunk| async move {
            if chunk[0].0.timestamp_ms == 2 {
                std::future::pending::<()>().await;
            }
            Ok(())
        });
        assert!(futures::FutureExt::now_or_never(replay).is_none());
        let st = statuses()["cancel"].clone();
        assert_eq!((st.replayed, st.replay_risk_events), (0, 1));
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
        std::fs::remove_file(path).unwrap();
        remove("cancel");
    }

    #[tokio::test]
    async fn corrupt_line_is_not_a_successful_replay() {
        let path = std::env::temp_dir().join(format!("warren-corrupt-{}", std::process::id()));
        std::fs::write(&path, "bad json\n").unwrap();
        let mut spool = Spool::open("corrupt", path.clone(), 4096);
        spool.append(&[ev(1)], "down").unwrap();
        spool
            .replay(1, |events| async move {
                assert_eq!(events.len(), 1);
                Ok(())
            })
            .await
            .unwrap();
        let st = serde_json::to_value(&statuses()["corrupt"]).unwrap();
        assert_eq!(st["replayed"], 1);
        assert_eq!(st["invalid_dropped"], 1);
        assert!(!path.exists());
        remove("corrupt");
    }

    #[tokio::test]
    async fn replay_skips_rewrite_when_first_chunk_fails() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!(
            "warren-spool-norewrite-{}-{}",
            std::process::id(),
            super::super::bg::now_ms()
        ));
        let path = dir.join("log-spool.jsonl");
        let mut s = Spool::open("t_norewrite", path.clone(), 1 << 20);
        s.append(&(0..4).map(ev).collect::<Vec<_>>(), "down")
            .unwrap();
        let meta_before = std::fs::metadata(&path).unwrap();
        let r = s
            .replay(2, |_| async { Err(anyhow::anyhow!("still down")) })
            .await;
        assert!(r.is_err());
        let meta_after = std::fs::metadata(&path).unwrap();
        // Because chunk 0 failed (done == 0), the spool file must not be rewritten/replaced.
        assert_eq!(meta_before.ino(), meta_after.ino());
        assert_eq!(meta_before.len(), meta_after.len());
        assert_eq!(s.events, 4);
        assert_eq!(
            statuses()["t_norewrite"].last_error.as_deref(),
            Some("still down")
        );
        remove("t_norewrite");
        assert!(!statuses().contains_key("t_norewrite"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
