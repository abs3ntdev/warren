//! Peer config sync (`cluster.sync`).
//!
//! **What syncs**: every config source file *except* the node-local overlay
//! [`LOCAL_FILE`](crate::config::LOCAL_FILE) (`local.jsonc`), byte for byte (comments kept).
//! Host-specific settings (listen addresses, `cluster.peers`, node name, secret paths, a
//! plugin's `allow_net` host, ...) go in `local.jsonc`, which is applied last as an overlay
//! and never leaves the node.
//!
//! **Direction**: the node that got the edit pushes it to its peers (UI/API edit, file change,
//! SIGHUP reload). A change that arrived from a peer is never pushed again (no ping-pong).
//!
//! **Conflicts** (fast-forward only): every node keeps the list of shared-config hashes it
//! has had ([`SyncState::history`], persisted in `state_dir/config-sync.json`). A push carries
//! the sender's history. The receiver applies it only if its own current hash is in that
//! history, i.e. the sender has already seen everything the receiver has. Otherwise both
//! sides changed since their last common version and the receiver answers `409
//! sync_conflict`: nothing is overwritten and both nodes report the conflict until someone
//! resolves it with a forced push (`POST /cluster/sync {"force": true}`) or a pull.
//!
//! VRRP-master-authoritative sync was rejected: a keepalived flap or split brain would
//! silently revert edits made on the backup node.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::{Config, LOCAL_FILE};

/// File name used for a single-file config in sync payloads, so nodes with differently named
/// config files still compare equal.
const SINGLE: &str = "config.jsonc";
const HISTORY_MAX: usize = 256;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// Push every local change to the peers (debounced) and accept peer pushes.
    #[default]
    Auto,
    /// Accept peer pushes; push only on `POST /api/v1/cluster/sync`.
    Manual,
    /// No sync in either direction.
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct SyncConfig {
    /// `auto` (default), `manual` or `off`. Set it per node in `local.jsonc`.
    pub mode: SyncMode,
    /// Quiet period after a change before pushing (ms).
    pub debounce_ms: u64,
    /// Auto mode: poll the config files for changes made outside warren and reload + push them.
    pub watch_files: bool,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            mode: SyncMode::Auto,
            debounce_ms: 2000,
            watch_files: true,
        }
    }
}

/// Content hash of a shared file set (16 hex chars of SHA-256).
pub fn shared_hash(files: &BTreeMap<String, String>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for (n, t) in files {
        h.update(n.as_bytes());
        h.update([0]);
        h.update(t.as_bytes());
        h.update([0]);
    }
    h.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The synced part of the config at `path`: `(dir, files)` without `local.jsonc`. A single
/// file is keyed as `config.jsonc`.
pub fn shared_files(path: &Path) -> Result<(bool, BTreeMap<String, String>)> {
    let (dir, mut files) = crate::snapshot::read_sources(path)?;
    files.remove(LOCAL_FILE);
    if !dir {
        let t = files.into_values().next().context("no config file")?;
        files = BTreeMap::from([(SINGLE.to_string(), t)]);
    }
    Ok((dir, files))
}

fn local_path(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.join(LOCAL_FILE)
    } else {
        path.with_file_name(LOCAL_FILE)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Already identical.
    Noop,
    /// Fast-forward (or forced): write it.
    Apply,
    /// Both sides changed since the last common version.
    Conflict,
}

/// Should a node at `current` accept `incoming` from a sender whose hash history is `sender_history`?
pub fn decide(current: &str, incoming: &str, sender_history: &[String], force: bool) -> Decision {
    if current == incoming {
        Decision::Noop
    } else if force || sender_history.iter().any(|h| h == current) {
        Decision::Apply
    } else {
        Decision::Conflict
    }
}

/// Body of a peer push (`POST /api/v1/cluster/sync/receive`) and of `GET .../export`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Payload {
    /// Sender node name.
    pub node: String,
    pub dir: bool,
    /// Shared files (never `local.jsonc`).
    pub files: BTreeMap<String, String>,
    pub hash: String,
    /// Hashes the sender has had, oldest first (includes `hash`).
    #[serde(default)]
    pub history: Vec<String>,
    /// Overwrite even on conflict (manual resolution).
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
pub struct Conflict {
    /// Peer URL (outgoing push) or peer node name (incoming push).
    pub peer: String,
    pub ours: String,
    pub theirs: String,
    /// `push` (our push was refused) or `receive` (we refused theirs).
    pub direction: String,
    pub at: u64,
}

#[derive(Debug, Clone, Default, Serialize, JsonSchema, PartialEq)]
pub struct PeerSync {
    pub url: String,
    /// Peer node name, once known.
    pub node: Option<String>,
    /// Peer's shared-config hash at the last contact.
    pub hash: Option<String>,
    /// `unknown`, `in_sync`, `conflict`, `error`.
    pub status: String,
    pub error: Option<String>,
    pub last_ok: Option<u64>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct SyncStatus {
    pub mode: SyncMode,
    pub node: String,
    /// Shared-config hash of this node (files without `local.jsonc`).
    pub hash: String,
    /// A local change is waiting for the debounce to push.
    pub pending: bool,
    pub token_configured: bool,
    pub last_push: Option<u64>,
    pub last_receive: Option<u64>,
    pub peers: Vec<PeerSync>,
    pub conflicts: Vec<Conflict>,
}

#[derive(Default, Serialize, Deserialize)]
struct Persisted {
    history: VecDeque<String>,
}

#[derive(Default)]
struct SyncState {
    history: VecDeque<String>,
    loaded_from: Option<PathBuf>,
    dirty_since: Option<Instant>,
    last_push: Option<u64>,
    last_receive: Option<u64>,
    peers: BTreeMap<String, PeerSync>,
    conflicts: Vec<Conflict>,
    /// Last disk hash seen by the file poller.
    disk_hash: Option<String>,
}

pub struct ConfigSync {
    path: Option<PathBuf>,
    state: Mutex<SyncState>,
    /// Serializes config writes (API edits, peer pushes, pulls).
    pub write_lock: tokio::sync::Mutex<()>,
    client: reqwest::Client,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Node name: `cluster.node_name`, else the hostname.
pub fn node_name(cfg: &Config) -> String {
    cfg.cluster
        .node_name
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(crate::alerts::hostname)
}

/// Peer token from `cluster.peer_token_file` (relative to the config dir). Never logged.
pub fn peer_token(cfg: &Config, config_path: Option<&Path>) -> Option<String> {
    let f = cfg.cluster.peer_token_file.as_ref()?;
    let p = if f.is_absolute() {
        f.clone()
    } else {
        crate::plugins::base_dir(config_path).join(f)
    };
    std::fs::read_to_string(&p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Error from a sync operation, mapped to an API error by the handlers.
#[derive(Debug)]
pub enum SyncError {
    Conflict { ours: String, theirs: String },
    Disabled(String),
    Invalid(String),
    Other(anyhow::Error),
}

impl From<anyhow::Error> for SyncError {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e)
    }
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct PushResult {
    pub peer: String,
    /// `in_sync`, `applied`, `conflict`, `error`, `skipped`.
    pub result: String,
    pub hash: Option<String>,
    pub error: Option<String>,
}

impl ConfigSync {
    pub fn new(path: Option<PathBuf>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        Self {
            path,
            state: Mutex::default(),
            write_lock: Default::default(),
            client,
        }
    }

    fn state_file(cfg: &Config) -> PathBuf {
        cfg.server.state_dir.join("config-sync.json")
    }

    fn load_history(&self, st: &mut SyncState, cfg: &Config) {
        let f = Self::state_file(cfg);
        if st.loaded_from.as_ref() == Some(&f) {
            return;
        }
        st.loaded_from = Some(f.clone());
        if let Ok(p) = std::fs::read_to_string(&f)
            .and_then(|s| serde_json::from_str::<Persisted>(&s).map_err(std::io::Error::other))
        {
            st.history = p.history;
        }
    }

    fn remember(&self, st: &mut SyncState, cfg: &Config, hashes: &[String]) {
        self.load_history(st, cfg);
        let mut changed = false;
        for h in hashes {
            if !st.history.contains(h) {
                st.history.push_back(h.clone());
                changed = true;
            }
        }
        while st.history.len() > HISTORY_MAX {
            st.history.pop_front();
        }
        if changed {
            let body = serde_json::to_string(&Persisted {
                history: st.history.clone(),
            })
            .unwrap_or_default();
            let f = Self::state_file(cfg);
            let tmp = f.with_extension("json.tmp");
            if let Err(e) = std::fs::write(&tmp, body).and_then(|_| std::fs::rename(&tmp, &f)) {
                tracing::warn!("config sync: saving {}: {e}", f.display());
            }
        }
    }

    fn current(&self) -> Result<(bool, BTreeMap<String, String>, String)> {
        let path = self
            .path
            .as_ref()
            .context("server started without a config path")?;
        let (dir, files) = shared_files(path)?;
        let h = shared_hash(&files);
        Ok((dir, files, h))
    }

    /// Current shared-config hash (empty without a config path).
    pub fn hash(&self) -> String {
        self.current().map(|c| c.2).unwrap_or_default()
    }

    /// Called after every successful (re)load. Records the hash and, in auto mode, schedules a
    /// push unless the change came from a peer.
    pub fn note_reload(&self, cfg: &Config, source: &str) {
        let Ok((_, _, h)) = self.current() else {
            return;
        };
        let mut st = self.state.lock().unwrap();
        // Only a change of the shared files triggers a push (a local.jsonc edit or a plain
        // reload does not).
        let known = st.disk_hash.as_deref() == Some(h.as_str());
        self.remember(&mut st, cfg, std::slice::from_ref(&h));
        st.disk_hash = Some(h);
        let from_peer = source.starts_with("peer");
        if cfg.cluster.sync.mode == SyncMode::Auto
            && !from_peer
            && source != "start"
            && !known
            && !cfg.cluster.peers.is_empty()
        {
            st.dirty_since = Some(Instant::now());
        }
    }

    fn payload(&self, cfg: &Config, force: bool) -> Result<Payload> {
        let (dir, files, hash) = self.current()?;
        let mut st = self.state.lock().unwrap();
        self.remember(&mut st, cfg, std::slice::from_ref(&hash));
        Ok(Payload {
            node: node_name(cfg),
            dir,
            files,
            hash,
            history: st.history.iter().cloned().collect(),
            force,
        })
    }

    pub fn status(&self, cfg: &Config) -> SyncStatus {
        let hash = self.hash();
        let mut st = self.state.lock().unwrap();
        self.load_history(&mut st, cfg);
        let peers = cfg
            .cluster
            .peers
            .iter()
            .map(|u| {
                st.peers.get(u).cloned().unwrap_or_else(|| PeerSync {
                    url: u.clone(),
                    status: "unknown".into(),
                    ..Default::default()
                })
            })
            .collect();
        SyncStatus {
            mode: cfg.cluster.sync.mode,
            node: node_name(cfg),
            hash,
            pending: st.dirty_since.is_some(),
            token_configured: peer_token(cfg, self.path.as_deref()).is_some(),
            last_push: st.last_push,
            last_receive: st.last_receive,
            peers,
            conflicts: st.conflicts.clone(),
        }
    }

    /// Record a peer's hash seen by drift detection.
    pub fn observe_peer(&self, url: &str, hash: &str) {
        let ours = self.hash();
        let mut st = self.state.lock().unwrap();
        let p = st.peers.entry(url.to_string()).or_insert_with(|| PeerSync {
            url: url.into(),
            status: "unknown".into(),
            ..Default::default()
        });
        p.hash = Some(hash.to_string());
        if hash == ours {
            p.status = "in_sync".into();
            p.error = None;
            p.last_ok = Some(now());
            st.conflicts.retain(|c| c.peer != url);
        }
    }

    /// Push the shared config to every peer now.
    pub async fn push_all(
        &self,
        server: &crate::server::Server,
        force: bool,
    ) -> Result<Vec<PushResult>, SyncError> {
        let cfg = server.resolver.config();
        if cfg.cluster.sync.mode == SyncMode::Off {
            return Err(SyncError::Disabled("cluster.sync.mode is off".into()));
        }
        let token = peer_token(&cfg, self.path.as_deref()).ok_or_else(|| {
            SyncError::Disabled("cluster.peer_token_file is not set or empty".into())
        })?;
        let payload = self.payload(&cfg, force)?;
        self.state.lock().unwrap().dirty_since = None;
        let mut out = vec![];
        for peer in &cfg.cluster.peers {
            let r = self.push_one(peer, &token, &payload).await;
            let mut st = self.state.lock().unwrap();
            st.last_push = Some(now());
            let p = st.peers.entry(peer.clone()).or_insert_with(|| PeerSync {
                url: peer.clone(),
                status: "unknown".into(),
                ..Default::default()
            });
            let res = match r {
                Ok((node, hash, applied)) => {
                    *p = PeerSync {
                        url: peer.clone(),
                        node: Some(node),
                        hash: Some(hash.clone()),
                        status: "in_sync".into(),
                        error: None,
                        last_ok: Some(now()),
                    };
                    st.conflicts.retain(|c| &c.peer != peer);
                    PushResult {
                        peer: peer.clone(),
                        result: if applied { "applied" } else { "in_sync" }.into(),
                        hash: Some(hash),
                        error: None,
                    }
                }
                Err(SyncError::Conflict { theirs, .. }) => {
                    p.status = "conflict".into();
                    p.hash = Some(theirs.clone());
                    p.error = None;
                    tracing::warn!(
                        peer,
                        ours = payload.hash,
                        theirs,
                        "config sync conflict: peer changed since the last common version, not overwritten"
                    );
                    st.conflicts.retain(|c| &c.peer != peer);
                    st.conflicts.push(Conflict {
                        peer: peer.clone(),
                        ours: payload.hash.clone(),
                        theirs: theirs.clone(),
                        direction: "push".into(),
                        at: now(),
                    });
                    crate::alerts::fire(
                        format!("sync:{peer}"),
                        "Config sync conflict",
                        format!(
                            "{peer} has config {theirs} that this node never had. Resolve with push (force) or pull."
                        ),
                        crate::alerts::Priority::High,
                    );
                    PushResult {
                        peer: peer.clone(),
                        result: "conflict".into(),
                        hash: Some(theirs),
                        error: None,
                    }
                }
                Err(e) => {
                    let msg = match e {
                        SyncError::Disabled(m) | SyncError::Invalid(m) => m,
                        SyncError::Other(e) => format!("{e:#}"),
                        SyncError::Conflict { .. } => unreachable!(),
                    };
                    p.status = "error".into();
                    p.error = Some(msg.clone());
                    tracing::warn!(peer, "config sync push failed: {msg}");
                    PushResult {
                        peer: peer.clone(),
                        result: "error".into(),
                        hash: None,
                        error: Some(msg),
                    }
                }
            };
            out.push(res);
        }
        Ok(out)
    }

    async fn push_one(
        &self,
        peer: &str,
        token: &str,
        payload: &Payload,
    ) -> Result<(String, String, bool), SyncError> {
        let url = format!("{}/api/v1/cluster/sync/receive", peer.trim_end_matches('/'));
        let resp = self
            .client
            .post(&url)
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(payload).map_err(|e| SyncError::Other(e.into()))?)
            .send()
            .await
            .map_err(|e| SyncError::Other(e.into()))?;
        let status = resp.status().as_u16();
        let v: serde_json::Value =
            serde_json::from_slice(&resp.bytes().await.unwrap_or_default()).unwrap_or_default();
        match status {
            200 => Ok((
                v["node"].as_str().unwrap_or_default().to_string(),
                v["hash"].as_str().unwrap_or_default().to_string(),
                v["applied"].as_bool().unwrap_or(false),
            )),
            409 if v["error"]["code"] == "sync_conflict" => Err(SyncError::Conflict {
                ours: payload.hash.clone(),
                theirs: v["error"]["theirs"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            }),
            _ => Err(SyncError::Other(anyhow::anyhow!(
                "{url}: HTTP {status}: {}",
                v["error"]["message"].as_str().unwrap_or("")
            ))),
        }
    }

    /// Apply a peer's push (or a pulled payload). Returns `(applied, hash)`.
    pub async fn receive(
        &self,
        server: &crate::server::Server,
        p: Payload,
        source: &str,
    ) -> Result<(bool, String), SyncError> {
        let cfg = server.resolver.config();
        if cfg.cluster.sync.mode == SyncMode::Off {
            return Err(SyncError::Disabled(
                "cluster.sync.mode is off on this node".into(),
            ));
        }
        let path = self
            .path
            .clone()
            .context("server started without a config path")?;
        let _g = self.write_lock.lock().await;
        let (dir, files, cur) = self.current()?;
        if shared_hash(&p.files) != p.hash {
            return Err(SyncError::Invalid(
                "payload hash does not match its files".into(),
            ));
        }
        match decide(&cur, &p.hash, &p.history, p.force) {
            Decision::Noop => {
                let mut st = self.state.lock().unwrap();
                self.remember(&mut st, &cfg, std::slice::from_ref(&cur));
                st.conflicts.retain(|c| c.peer != p.node);
                return Ok((false, cur));
            }
            Decision::Conflict => {
                let mut st = self.state.lock().unwrap();
                st.conflicts.retain(|c| c.peer != p.node);
                st.conflicts.push(Conflict {
                    peer: p.node.clone(),
                    ours: cur.clone(),
                    theirs: p.hash.clone(),
                    direction: "receive".into(),
                    at: now(),
                });
                tracing::warn!(
                    peer = p.node,
                    ours = cur,
                    theirs = p.hash,
                    "config sync conflict: refusing peer push"
                );
                return Err(SyncError::Conflict {
                    ours: cur,
                    theirs: p.hash,
                });
            }
            Decision::Apply => {}
        }
        let _ = files;
        // Full new source set: the peer's shared files + our own local.jsonc.
        let (_, mut all) = crate::snapshot::read_sources(&path)?;
        all.remove(LOCAL_FILE);
        let local = std::fs::read_to_string(local_path(&path)).ok();
        let new: BTreeMap<String, String> = if dir {
            for n in p.files.keys() {
                crate::api::edit::check_name(n).map_err(|e| SyncError::Invalid(e.to_string()))?;
                if n == LOCAL_FILE {
                    return Err(SyncError::Invalid(
                        "payload must not contain local.jsonc".into(),
                    ));
                }
            }
            p.files.clone()
        } else {
            if p.files.len() != 1 {
                return Err(SyncError::Invalid(
                    "this node has a single-file config; the peer sent several files".into(),
                ));
            }
            let name = all.keys().next().cloned().context("no config file")?;
            BTreeMap::from([(name, p.files.values().next().cloned().unwrap_or_default())])
        };
        let mut check = new.clone();
        if let Some(l) = &local {
            check.insert(LOCAL_FILE.into(), l.clone());
        }
        crate::api::edit::validate(&check).map_err(|e| {
            SyncError::Invalid(format!("peer config does not validate here: {e:#}"))
        })?;
        let (_, old) = crate::snapshot::read_sources(&path)?;
        let write_set = if dir { check.clone() } else { new.clone() };
        crate::api::edit::write_sources(&path, dir, &write_set)?;
        if let Err(e) = server.reload_with_reason(source).await {
            let _ = crate::api::edit::write_sources(&path, dir, &old);
            let _ = server.reload_with_reason("peer: revert failed sync").await;
            return Err(SyncError::Invalid(format!(
                "reload failed, change reverted: {e:#}"
            )));
        }
        let mut st = self.state.lock().unwrap();
        let cfg = server.resolver.config();
        self.remember(&mut st, &cfg, &p.history);
        st.last_receive = Some(now());
        st.conflicts.retain(|c| c.peer != p.node);
        st.dirty_since = None;
        tracing::info!(peer = p.node, hash = p.hash, "config synced from peer");
        Ok((true, p.hash))
    }

    /// Fetch `peer`'s shared config and apply it here (forced).
    pub async fn pull(
        &self,
        server: &crate::server::Server,
        peer: Option<&str>,
    ) -> Result<(bool, String, String), SyncError> {
        let cfg = server.resolver.config();
        let peer = match peer {
            Some(p) => cfg
                .cluster
                .peers
                .iter()
                .find(|u| u.as_str() == p)
                .cloned()
                .ok_or_else(|| SyncError::Invalid(format!("{p} is not in cluster.peers")))?,
            None => cfg
                .cluster
                .peers
                .first()
                .cloned()
                .ok_or_else(|| SyncError::Invalid("cluster.peers is empty".into()))?,
        };
        let token = peer_token(&cfg, self.path.as_deref()).ok_or_else(|| {
            SyncError::Disabled("cluster.peer_token_file is not set or empty".into())
        })?;
        let url = format!("{}/api/v1/cluster/sync/export", peer.trim_end_matches('/'));
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| SyncError::Other(e.into()))?;
        if !resp.status().is_success() {
            return Err(SyncError::Other(anyhow::anyhow!(
                "{url}: HTTP {}",
                resp.status()
            )));
        }
        let body = resp.bytes().await.map_err(|e| SyncError::Other(e.into()))?;
        let mut p: Payload =
            serde_json::from_slice(&body).map_err(|e| SyncError::Other(e.into()))?;
        p.force = true;
        let node = p.node.clone();
        let (applied, hash) = self
            .receive(server, p, &format!("peer-pull:{node}"))
            .await?;
        {
            let mut st = self.state.lock().unwrap();
            st.conflicts.retain(|c| c.peer != peer);
            st.peers.insert(
                peer.clone(),
                PeerSync {
                    url: peer.clone(),
                    node: Some(node),
                    hash: Some(hash.clone()),
                    status: "in_sync".into(),
                    error: None,
                    last_ok: Some(now()),
                },
            );
        }
        Ok((applied, hash, peer))
    }

    /// Payload for `GET /cluster/sync/export`.
    pub fn export(&self, cfg: &Config) -> Result<Payload, SyncError> {
        if cfg.cluster.sync.mode == SyncMode::Off {
            return Err(SyncError::Disabled(
                "cluster.sync.mode is off on this node".into(),
            ));
        }
        Ok(self.payload(cfg, false)?)
    }

    /// Set `cluster.sync.mode` in this node's `local.jsonc` (created if missing) and reload.
    pub async fn set_mode(
        &self,
        server: &crate::server::Server,
        mode: SyncMode,
    ) -> Result<(), SyncError> {
        let path = self
            .path
            .clone()
            .context("server started without a config path")?;
        let _g = self.write_lock.lock().await;
        let lp = local_path(&path);
        let old = std::fs::read_to_string(&lp).ok();
        let files = BTreeMap::from([(
            LOCAL_FILE.to_string(),
            old.clone()
                .unwrap_or_else(|| "// Node-local settings (never synced to peers).\n{}\n".into()),
        )]);
        let v = serde_json::to_value(mode).unwrap_or_default();
        let new = crate::api::edit::set_section(&files, &["cluster", "sync"], "mode", &v)?;
        let text = new[LOCAL_FILE].clone();
        let (_, mut all) = crate::snapshot::read_sources(&path)?;
        all.remove(LOCAL_FILE);
        all.insert(LOCAL_FILE.into(), text.clone());
        crate::api::edit::validate(&all).map_err(|e| SyncError::Invalid(format!("{e:#}")))?;
        let tmp = lp.with_extension("jsonc.warren-tmp");
        std::fs::write(&tmp, &text)
            .and_then(|_| std::fs::rename(&tmp, &lp))
            .with_context(|| format!("writing {}", lp.display()))?;
        if let Err(e) = server.reload_with_reason("api: sync mode").await {
            match old {
                Some(o) => {
                    let _ = std::fs::write(&lp, o);
                }
                None => {
                    let _ = std::fs::remove_file(&lp);
                }
            }
            let _ = server.reload_with_reason("api: revert sync mode").await;
            return Err(SyncError::Invalid(format!("{e:#}")));
        }
        Ok(())
    }

    /// One tick of the background loop: file polling and debounced auto push.
    async fn tick(&self, server: &crate::server::Server) {
        let cfg = server.resolver.config();
        if cfg.cluster.sync.mode != SyncMode::Auto {
            self.state.lock().unwrap().dirty_since = None;
            return;
        }
        let debounce = Duration::from_millis(cfg.cluster.sync.debounce_ms);
        if cfg.cluster.sync.watch_files
            && let Ok((_, _, h)) = self.current()
        {
            let seen = self.state.lock().unwrap().disk_hash.clone();
            if seen.as_deref() != Some(h.as_str()) {
                // Let editors finish writing, then reload (which schedules the push).
                tokio::time::sleep(debounce).await;
                if self.current().map(|c| c.2).ok().as_deref() == Some(h.as_str()) {
                    let _g = self.write_lock.lock().await;
                    // A writer (API edit, peer push) may have reloaded it meanwhile.
                    if self.state.lock().unwrap().disk_hash.as_deref() == Some(h.as_str()) {
                        return;
                    }
                    match server.reload_with_reason("file change").await {
                        Ok(()) => tracing::info!("config files changed on disk, reloaded"),
                        Err(e) => {
                            tracing::warn!(
                                "config files changed on disk but do not load, not syncing: {e:#}"
                            );
                            self.state.lock().unwrap().disk_hash = Some(h);
                        }
                    }
                }
                return;
            }
        }
        let due = self
            .state
            .lock()
            .unwrap()
            .dirty_since
            .is_some_and(|t| t.elapsed() >= debounce);
        if due {
            match self.push_all(server, false).await {
                Ok(r) => tracing::info!(peers = r.len(), "config pushed to peers"),
                Err(SyncError::Disabled(m)) => tracing::warn!("config sync: {m}"),
                Err(e) => tracing::warn!("config sync push failed: {e:?}"),
            }
        }
    }
}

/// Background loop: debounced push + file polling.
pub async fn run(
    server: std::sync::Arc<crate::server::Server>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
        server.sync.tick(&server).await;
    }
}

/// Validate a mode string (used by the API).
pub fn parse_mode(s: &str) -> Result<SyncMode> {
    match s {
        "auto" => Ok(SyncMode::Auto),
        "manual" => Ok(SyncMode::Manual),
        "off" => Ok(SyncMode::Off),
        _ => bail!("mode must be auto, manual or off"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn fast_forward_conflict_and_force() {
        // Receiver is at a version the sender has had: fast-forward.
        assert_eq!(decide("o", "n", &h(&["o", "n"]), false), Decision::Apply);
        // Identical: nothing to do.
        assert_eq!(decide("n", "n", &h(&["n"]), false), Decision::Noop);
        // Receiver changed since the last common version: refuse.
        assert_eq!(
            decide("b1", "a1", &h(&["o", "a1"]), false),
            Decision::Conflict
        );
        // Never synced and different: conflict, unless forced.
        assert_eq!(decide("x", "y", &[], false), Decision::Conflict);
        assert_eq!(decide("x", "y", &[], true), Decision::Apply);
        // Ping-pong back after the receiver applied: the original sender already has it.
        assert_eq!(decide("n", "n", &h(&["o", "n"]), false), Decision::Noop);
    }

    #[test]
    fn shared_files_skip_local_and_normalize_single_file() {
        let d = std::env::temp_dir().join(format!("warren-sync-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("dir")).unwrap();
        std::fs::write(d.join("dir/10-base.jsonc"), "{}").unwrap();
        std::fs::write(
            d.join("dir/local.jsonc"),
            r#"{"cluster": {"peers": ["http://x:1"]}}"#,
        )
        .unwrap();
        let (dir, f) = shared_files(&d.join("dir")).unwrap();
        assert!(dir);
        assert_eq!(f.keys().collect::<Vec<_>>(), vec!["10-base.jsonc"]);
        let before = shared_hash(&f);
        std::fs::write(
            d.join("dir/local.jsonc"),
            r#"{"cluster": {"peers": ["http://y:1"]}}"#,
        )
        .unwrap();
        assert_eq!(
            shared_hash(&shared_files(&d.join("dir")).unwrap().1),
            before,
            "local edits do not change the shared hash"
        );
        std::fs::write(d.join("tower.jsonc"), "{}").unwrap();
        std::fs::write(d.join("dietpi.jsonc"), "{}").unwrap();
        assert_eq!(
            shared_hash(&shared_files(&d.join("tower.jsonc")).unwrap().1),
            shared_hash(&shared_files(&d.join("dietpi.jsonc")).unwrap().1)
        );
        std::fs::remove_dir_all(&d).ok();
    }
}
