//! Peer config-drift detection.
//!
//! Every node exposes `config_hash` on `GET /health`. With `[cluster] peers`
//! set, a background task periodically fetches each peer's `/health` and
//! compares hashes. A mismatch that persists for `drift_grace_checks`
//! consecutive checks (so a node mid-`git pull` does not page), and for at least
//! `drift_alert_minutes`, raises a `config drift` alert. Config content syncs peer to peer (`cluster.sync`, src/config_sync.rs) or via git (`deploy/sync.sh`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::Config;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct ClusterConfig {
    /// Peer HTTP base URLs, e.g. `["http://dietpi:8053"]`.
    pub peers: Vec<String>,
    /// Seconds between drift checks.
    pub interval_secs: u64,
    /// Consecutive mismatches before alerting.
    pub drift_grace_checks: u32,
    /// Also require the mismatch to have persisted this many minutes before
    /// alerting (0 = checks only).
    pub drift_alert_minutes: u64,
    /// Node name reported to peers (default: hostname). Node-local: set in `local.jsonc`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    /// File holding the shared peer token (secret, never logged). Peers authenticate config
    /// pushes with it, and it must also be listed as an `admin` token in `api.tokens` on every
    /// node. Relative paths resolve against the config dir.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_token_file: Option<std::path::PathBuf>,
    /// Config auto-sync between peers (see `src/config_sync.rs`). Files except `local.jsonc`
    /// are pushed by the node that changed them.
    pub sync: crate::config_sync::SyncConfig,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            peers: vec![],
            interval_secs: 60,
            drift_grace_checks: 3,
            drift_alert_minutes: 0,
            node_name: None,
            peer_token_file: None,
            sync: Default::default(),
        }
    }
}

/// Stable hash of the parts of the config that must match across nodes.
/// Node-local sections (`server`, `cluster`, `alerts.ntfy.node`) are excluded.
pub fn config_hash(cfg: &Config) -> String {
    let mut v = serde_json::to_value(cfg).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        o.remove("server");
        o.remove("cluster");
        if let Some(n) = o
            .get_mut("alerts")
            .and_then(|a| a.get_mut("ntfy"))
            .and_then(|n| n.as_object_mut())
        {
            n.remove("node");
        }
    }
    // serde_json maps are sorted (no preserve_order), so this is canonical.
    let s = serde_json::to_string(&v).unwrap_or_default();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PeerState {
    InSync,
    Drift { theirs: String, streak: u32 },
    Unreachable { error: String, streak: u32 },
}

/// Tracks per-peer streaks and decides when to alert.
#[derive(Default)]
pub struct DriftTracker {
    drift: HashMap<String, u32>,
    /// When the current drift streak started, and whether it was alerted.
    since: HashMap<String, (Instant, bool)>,
    down: HashMap<String, u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    None,
    DriftDetected,
    DriftResolved,
    PeerDown,
    PeerUp,
}

impl DriftTracker {
    /// Feed one observation; returns the alert-worthy transition (if any).
    pub fn observe(
        &mut self,
        peer: &str,
        ours: &str,
        theirs: Result<&str, &str>,
        grace: u32,
    ) -> (PeerState, Event) {
        self.observe_at(peer, ours, theirs, grace, Duration::ZERO, Instant::now())
    }

    /// Like [`observe`](Self::observe), but drift alerts only once the mismatch has
    /// lasted `grace` checks *and* `min_age` of wall time.
    pub fn observe_at(
        &mut self,
        peer: &str,
        ours: &str,
        theirs: Result<&str, &str>,
        grace: u32,
        min_age: Duration,
        now: Instant,
    ) -> (PeerState, Event) {
        let grace = grace.max(1);
        match theirs {
            Ok(h) => {
                let was_down = self.down.remove(peer).is_some_and(|n| n >= grace);
                if h == ours {
                    self.drift.remove(peer);
                    let was_drift = self.since.remove(peer).is_some_and(|(_, alerted)| alerted);
                    let ev = if was_drift {
                        Event::DriftResolved
                    } else if was_down {
                        Event::PeerUp
                    } else {
                        Event::None
                    };
                    (PeerState::InSync, ev)
                } else {
                    let n = self.drift.entry(peer.to_string()).or_default();
                    *n += 1;
                    let n = *n;
                    let (start, alerted) =
                        self.since.entry(peer.to_string()).or_insert((now, false));
                    let ev = if !*alerted && n >= grace && now.duration_since(*start) >= min_age {
                        *alerted = true;
                        Event::DriftDetected
                    } else if was_down {
                        Event::PeerUp
                    } else {
                        Event::None
                    };
                    (
                        PeerState::Drift {
                            theirs: h.to_string(),
                            streak: n,
                        },
                        ev,
                    )
                }
            }
            Err(e) => {
                let n = self.down.entry(peer.to_string()).or_default();
                *n += 1;
                let ev = if *n == grace {
                    Event::PeerDown
                } else {
                    Event::None
                };
                (
                    PeerState::Unreachable {
                        error: e.to_string(),
                        streak: *n,
                    },
                    ev,
                )
            }
        }
    }
}

/// Fetch a peer's config hash from its `/health`.
pub async fn fetch_peer_hash(client: &reqwest::Client, peer: &str) -> Result<String> {
    Ok(fetch_peer_hashes(client, peer).await?.0)
}

/// `(config_hash, sync_hash)` from a peer's `/health`. `sync_hash` (hash of the shared files,
/// without `local.jsonc`) is absent on older peers.
pub async fn fetch_peer_hashes(
    client: &reqwest::Client,
    peer: &str,
) -> Result<(String, Option<String>)> {
    let url = format!("{}/health", peer.trim_end_matches('/'));
    let v: serde_json::Value = serde_json::from_str(
        &client
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?,
    )?;
    let c = v
        .get("config_hash")
        .and_then(|h| h.as_str())
        .map(String::from)
        .context("peer /health has no config_hash")?;
    // Build identity (newer peers): recorded for `/status` `build_drift`.
    crate::build::set_peer(
        peer,
        v.get("build")
            .and_then(|b| serde_json::from_value(b.clone()).ok()),
    );
    Ok((
        c,
        v.get("sync_hash")
            .and_then(|h| h.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from),
    ))
}

/// One round of checks against every peer. Records metrics and fires alerts.
pub async fn check_once(
    client: &reqwest::Client,
    tracker: &mut DriftTracker,
    cfg: &Config,
) -> Vec<(String, PeerState)> {
    check_once_with(client, tracker, cfg, None).await
}

/// Like [`check_once`]. With `sync` (this node's [`ConfigSync`](crate::config_sync::ConfigSync)),
/// peers that report a `sync_hash` are compared on the shared files only, so `local.jsonc`
/// overrides (e.g. a plugin's `allow_net` host) do not count as drift.
pub async fn check_once_with(
    client: &reqwest::Client,
    tracker: &mut DriftTracker,
    cfg: &Config,
    sync: Option<&crate::config_sync::ConfigSync>,
) -> Vec<(String, PeerState)> {
    use crate::alerts::{Priority, fire, resolved};
    let full = config_hash(cfg);
    let shared = sync.map(|s| s.hash()).filter(|h| !h.is_empty());
    let mut out = vec![];
    for peer in &cfg.cluster.peers {
        let r = fetch_peer_hashes(client, peer)
            .await
            .map_err(|e| format!("{e:#}"));
        if r.is_err() {
            crate::build::set_peer(peer, None);
        }
        let (ours, r) = match (&shared, r) {
            (Some(s), Ok((_, Some(theirs)))) => {
                if let Some(sy) = sync {
                    sy.observe_peer(peer, &theirs);
                }
                (s.clone(), Ok(theirs))
            }
            (_, r) => (full.clone(), r.map(|x| x.0)),
        };
        let theirs = r.as_deref().map_err(|e| e.as_str());
        let min_age = Duration::from_secs(cfg.cluster.drift_alert_minutes * 60);
        let (state, ev) = tracker.observe_at(
            peer,
            &ours,
            theirs,
            cfg.cluster.drift_grace_checks,
            min_age,
            Instant::now(),
        );
        crate::metrics::global().peer_status(
            peer,
            !matches!(state, PeerState::Unreachable { .. }),
            state == PeerState::InSync,
        );
        let dkey = format!("drift:{peer}");
        let pkey = format!("peer:{peer}");
        match (&ev, &state) {
            (Event::DriftDetected, PeerState::Drift { theirs, .. }) => {
                tracing::warn!(peer, ours, theirs, "config drift");
                fire(
                    &dkey,
                    "Config drift",
                    format!(
                        "{peer} has config {theirs}, this node has {ours}. Compare `warren history` (config-history plugin) on both nodes."
                    ),
                    Priority::High,
                );
            }
            (Event::DriftResolved, _) => {
                resolved(&dkey);
                fire(
                    format!("{dkey}:ok"),
                    "Config drift resolved",
                    format!("{peer} back in sync ({ours})"),
                    Priority::Low,
                );
            }
            (Event::PeerDown, PeerState::Unreachable { error, .. }) => fire(
                &pkey,
                "Peer unreachable",
                format!("{peer}: {error}"),
                Priority::Default,
            ),
            (Event::PeerUp, _) => resolved(&pkey),
            _ => {}
        }
        out.push((peer.clone(), state));
    }
    out
}

/// Background loop; reads cluster settings from the live config each round.
pub async fn run(
    server: std::sync::Arc<crate::server::Server>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_default();
    let mut tracker = DriftTracker::default();
    loop {
        let cfg = server.resolver.config();
        if !cfg.cluster.peers.is_empty() {
            check_once_with(&client, &mut tracker, &cfg, Some(&server.sync)).await;
        }
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(Duration::from_secs(cfg.cluster.interval_secs.max(5))) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_ignores_node_local_sections() {
        let a = Config::from_jsonc(
            r#"{"server": {"state_dir": "/a"}, "cluster": {"peers": ["http://b:1"]}}"#,
            "a",
        )
        .unwrap();
        let b = Config::from_jsonc(
            r#"{"server": {"state_dir": "/b"}, "cluster": {"peers": ["http://a:1"]}}"#,
            "b",
        )
        .unwrap();
        assert_eq!(config_hash(&a), config_hash(&b));
        let c = Config::from_jsonc(
            r#"{"rewrites": [{"name": "x.lan", "answer": "1.2.3.4"}]}"#,
            "c",
        )
        .unwrap();
        assert_ne!(config_hash(&a), config_hash(&c));
    }

    #[test]
    fn drift_needs_grace_and_resolves() {
        let mut t = DriftTracker::default();
        assert_eq!(t.observe("p", "a", Ok("b"), 2).1, Event::None);
        assert_eq!(t.observe("p", "a", Ok("b"), 2).1, Event::DriftDetected);
        assert_eq!(t.observe("p", "a", Ok("b"), 2).1, Event::None, "no repeat");
        assert_eq!(
            t.observe("p", "a", Ok("a"), 2),
            (PeerState::InSync, Event::DriftResolved)
        );
        // A single blip mismatch never alerts.
        assert_eq!(t.observe("p", "a", Ok("b"), 2).1, Event::None);
        assert_eq!(t.observe("p", "a", Ok("a"), 2).1, Event::None);
        assert_eq!(t.observe("p", "a", Err("refused"), 1).1, Event::PeerDown);
        assert_eq!(t.observe("p", "a", Ok("a"), 1).1, Event::PeerUp);
    }

    #[test]
    fn drift_alerts_only_after_min_age() {
        let mut t = DriftTracker::default();
        let t0 = Instant::now();
        let m = Duration::from_secs(600);
        let at = |s| t0 + Duration::from_secs(s);
        assert_eq!(t.observe_at("p", "a", Ok("b"), 1, m, at(0)).1, Event::None);
        assert_eq!(
            t.observe_at("p", "a", Ok("b"), 1, m, at(300)).1,
            Event::None
        );
        assert_eq!(
            t.observe_at("p", "a", Ok("b"), 1, m, at(600)).1,
            Event::DriftDetected
        );
        assert_eq!(
            t.observe_at("p", "a", Ok("b"), 1, m, at(900)).1,
            Event::None,
            "no repeat"
        );
        assert_eq!(
            t.observe_at("p", "a", Ok("a"), 1, m, at(960)).1,
            Event::DriftResolved
        );
        // Short drift resets the clock and never alerts or resolves.
        assert_eq!(
            t.observe_at("p", "a", Ok("b"), 1, m, at(1000)).1,
            Event::None
        );
        assert_eq!(
            t.observe_at("p", "a", Ok("a"), 1, m, at(1100)).1,
            Event::None
        );
        assert_eq!(
            t.observe_at("p", "a", Ok("b"), 1, m, at(1200)).1,
            Event::None
        );
    }

    #[tokio::test]
    async fn detects_drift_against_http_peer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b).await;
                let body = r#"{"status":"ok","config_hash":"deadbeef","build":{"version":"9.9.9","commit":"cafe","plugins":{}}}"#;
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
            }
        });
        let cfg = Config::from_jsonc(
            &format!(r#"{{"cluster": {{"peers": ["http://{addr}"], "drift_grace_checks": 1}}}}"#),
            "test",
        )
        .unwrap();
        let client = reqwest::Client::new();
        let mut t = DriftTracker::default();
        let r = check_once(&client, &mut t, &cfg).await;
        assert_eq!(
            r[0].1,
            PeerState::Drift {
                theirs: "deadbeef".into(),
                streak: 1
            }
        );
        assert_eq!(
            crate::build::peer(&format!("http://{addr}"))
                .unwrap()
                .version,
            "9.9.9"
        );
        assert!(
            crate::build::drift(&cfg.cluster.peers)
                .iter()
                .any(|d| d.kind == "version" && d.theirs.as_deref() == Some("9.9.9"))
        );
    }
}
