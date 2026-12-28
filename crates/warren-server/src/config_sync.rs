//! Peer config sync (`cluster.sync`).
//!
//! **What syncs**: every config source file *except* the node-local overlay
//! [`LOCAL_FILE`](warren_config::LOCAL_FILE) (`local.jsonc`), byte for byte (comments kept).
//! Host-specific settings (listen addresses, `cluster.peers`, node name, secret paths, a
//! plugin's `allow_net` host, ...) go in `local.jsonc`, which is applied last as an overlay
//! and never leaves the node.
//!
//! **Direction**: the node that got the edit pushes it to its peers (UI/API edit, file change,
//! SIGHUP reload). A change that arrived from a peer is never pushed again (no ping-pong).
//!
//! **Conflicts** (fast-forward only): every node keeps the list of shared-config hashes it
//! has had ([`Persisted::history`], persisted in `state_dir/config-sync.json`). A push carries
//! the sender's history. The receiver applies it only if its own current hash is in that
//! history, i.e. the sender has already seen everything the receiver has. Otherwise both
//! sides changed since their last common version and the receiver answers `409
//! sync_conflict`: nothing is overwritten and both nodes report the conflict until someone
//! resolves it with a forced push (`POST /cluster/sync {"force": true}`) or a pull.
//!
//! VRRP-master-authoritative sync was rejected: a keepalived flap or split brain would
//! silently revert edits made on the backup node.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use warren_config::edit::{Sibling, WriteLock};
use warren_config::{Config, LOCAL_FILE, ZoneKind};
use warren_dns_data::temp_rules::{TempContext, TempRules};
use warren_zones::dnssec;

static DNSSEC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// File name used for a single-file config in sync payloads, so nodes with differently named
/// config files still compare equal.
const SINGLE: &str = "config.jsonc";
const HISTORY_MAX: usize = 256;
const RETRY_MIN_SECS: u64 = 5;
const RETRY_MAX_SECS: u64 = 60;

/// Lightweight metadata fingerprint of shared config files: `(name, len, mtime, ino)`.
type DiskMeta = Vec<(String, u64, Option<SystemTime>, u64)>;

/// Snapshot of shared config files, optional DNSSEC keys, and their combined sync hash.
struct CurrentSync {
    dir: bool,
    files: BTreeMap<String, String>,
    dnssec_keys: BTreeMap<String, String>,
    hash: String,
}

fn file_ino(md: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        md.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = md;
        0
    }
}

fn read_disk_meta(path: &Path) -> Result<DiskMeta> {
    let mut out = Vec::new();
    if path.is_dir() {
        for e in std::fs::read_dir(path)? {
            let p = e?.path();
            if warren_config::is_config_file(&p) {
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                if name == LOCAL_FILE {
                    continue;
                }
                let md = std::fs::metadata(&p)?;
                out.push((name, md.len(), md.modified().ok(), file_ino(&md)));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
    } else {
        let name = path
            .file_name()
            .context("config path has no file name")?
            .to_string_lossy()
            .into_owned();
        let md = std::fs::metadata(path)?;
        out.push((name, md.len(), md.modified().ok(), file_ino(&md)));
    }
    Ok(out)
}

/// True when any file's `mtime` is within 1 second of now (guards against coarse-tick equal-size
/// edits on filesystems with coarse timestamp granularity).
fn disk_meta_is_recent(meta: &DiskMeta) -> bool {
    let now = SystemTime::now();
    meta.iter().any(|(_, _, mtime, _)| {
        mtime.is_none_or(|t| match now.duration_since(t) {
            Ok(d) => d < Duration::from_secs(1),
            Err(_) => true,
        })
    })
}

pub use warren_config::{SyncConfig, SyncMode};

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

/// Content hash of shared config files plus optional DNSSEC key material.
///
/// Returns the exact same hash as [`shared_hash`] when `include_dnssec` is `false` (or when
/// `dnssec_keys` is empty), so clusters with `sync_dnssec_keys: false` keep an identical `sync_hash`.
pub fn shared_hash_with_dnssec(
    files: &BTreeMap<String, String>,
    dnssec_keys: &BTreeMap<String, String>,
    include_dnssec: bool,
) -> String {
    if !include_dnssec || dnssec_keys.is_empty() {
        return shared_hash(files);
    }
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for (n, t) in files {
        h.update(n.as_bytes());
        h.update([0]);
        h.update(t.as_bytes());
        h.update([0]);
    }
    h.update(b"\0dnssec_keys\0");
    for (k, v) in dnssec_keys {
        h.update(k.as_bytes());
        h.update([0]);
        h.update(v.as_bytes());
        h.update([0]);
    }
    h.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// Only the signer's metadata and generated private key names belong to sync.
// In particular, never export or prune arbitrary .pkcs8 files or operator backups.
fn managed_key_file(file: &str) -> bool {
    if file == "keys.json" {
        return true;
    }
    let Some(stem) = file.strip_suffix(".pkcs8") else {
        return false;
    };
    let mut parts = stem.split('-');
    if !matches!(parts.next(), Some("ksk" | "zsk"))
        || !parts
            .next()
            .is_some_and(|tag| tag.len() == 5 && tag.parse::<u16>().is_ok())
    {
        return false;
    }
    match (parts.next(), parts.next(), parts.next()) {
        (None, None, None) => true,
        (Some(created), Some(suffix), None) => {
            created.parse::<u64>().is_ok()
                && suffix.len() == 8
                && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        }
        _ => false,
    }
}

/// Validate a relative DNSSEC key path of the exact form `<zone_dir>/<filename>`.
fn validate_dnssec_rel_path(rel: &str) -> Result<(&str, &str)> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains('\\')
        || rel.contains('\0')
    {
        bail!("invalid DNSSEC key path {rel:?}");
    }
    let mut comps = Path::new(rel).components();
    let (Some(Component::Normal(zone_os)), Some(Component::Normal(file_os)), None) =
        (comps.next(), comps.next(), comps.next())
    else {
        bail!("DNSSEC key path must have exactly two normal components (<zone>/<file>): {rel:?}");
    };
    let zone = zone_os
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 zone directory in {rel:?}"))?;
    let file = file_os
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 key filename in {rel:?}"))?;
    if zone.is_empty()
        || file.is_empty()
        || zone == "."
        || zone == ".."
        || file == "."
        || file == ".."
        || zone.starts_with('.')
        || file.starts_with('.')
        || zone.ends_with(".tmp")
        || !managed_key_file(file)
        || rel != format!("{zone}/{file}")
    {
        bail!("unsafe DNSSEC key path {rel:?}");
    }
    Ok((zone, file))
}

/// Read DNSSEC key files under `<state_dir>/dnssec/<zone>/` as `<zone>/<file>` -> base64 bytes.
///
/// Hidden files, `.tmp` files, and symlinks are ignored.
pub fn read_dnssec_keys(state_dir: &Path) -> Result<BTreeMap<String, String>> {
    let root = state_dir.join("dnssec");
    let root_md = match std::fs::symlink_metadata(&root) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e).with_context(|| format!("stat {}", root.display())),
    };
    if root_md.file_type().is_symlink() || !root_md.file_type().is_dir() {
        return Ok(BTreeMap::new());
    }

    let mut out = BTreeMap::new();
    for zentry in std::fs::read_dir(&root).with_context(|| format!("reading {}", root.display()))? {
        let zentry = zentry?;
        let zpath = zentry.path();
        let zmd = std::fs::symlink_metadata(&zpath)?;
        if zmd.file_type().is_symlink() || !zmd.file_type().is_dir() {
            continue;
        }
        let Some(zone_name) = zentry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if zone_name.starts_with('.') || zone_name.ends_with(".tmp") {
            continue;
        }
        for fentry in
            std::fs::read_dir(&zpath).with_context(|| format!("reading {}", zpath.display()))?
        {
            let fentry = fentry?;
            let fpath = fentry.path();
            let fmd = std::fs::symlink_metadata(&fpath)?;
            if fmd.file_type().is_symlink() || !fmd.file_type().is_file() {
                continue;
            }
            let Some(file_name) = fentry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if file_name.starts_with('.') || file_name.ends_with(".tmp") {
                continue;
            }
            let rel = format!("{zone_name}/{file_name}");
            if validate_dnssec_rel_path(&rel).is_err() {
                continue;
            }
            let bytes = std::fs::read(&fpath)
                .with_context(|| format!("reading DNSSEC key file {}", fpath.display()))?;
            out.insert(rel, BASE64_STANDARD.encode(bytes));
        }
    }
    Ok(out)
}

/// Atomically write synced DNSSEC key files into `<state_dir>/dnssec/<zone>/<file>`.
///
/// Validates every path strictly before touching disk, enforces `0700` directory and `0600` file
/// permissions on Unix, and returns `true` if any file content changed.
pub fn write_dnssec_keys(state_dir: &Path, keys: &BTreeMap<String, String>) -> Result<bool> {
    use std::io::Write as _;

    let mut decoded: Vec<(&str, &str, Vec<u8>)> = Vec::with_capacity(keys.len());
    for (rel, b64) in keys {
        let (zone, file) = validate_dnssec_rel_path(rel)?;
        let bytes = BASE64_STANDARD
            .decode(b64.trim())
            .with_context(|| format!("invalid base64 payload for DNSSEC key {rel:?}"))?;
        decoded.push((zone, file, bytes));
    }
    if decoded.is_empty() {
        return Ok(false);
    }

    let root = state_dir.join("dnssec");
    if let Ok(md) = std::fs::symlink_metadata(&root)
        && md.file_type().is_symlink()
    {
        bail!("refusing to write through symlink {}", root.display());
    }
    std::fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting 0700 permissions on {}", root.display()))?;
    }

    let mut changed = false;
    for (zone, file, bytes) in decoded {
        let zone_dir = root.join(zone);
        if let Ok(md) = std::fs::symlink_metadata(&zone_dir)
            && md.file_type().is_symlink()
        {
            bail!("refusing to write through symlink {}", zone_dir.display());
        }
        std::fs::create_dir_all(&zone_dir)
            .with_context(|| format!("creating {}", zone_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&zone_dir, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("setting 0700 permissions on {}", zone_dir.display()))?;
        }

        let target = zone_dir.join(file);
        if let Ok(md) = std::fs::symlink_metadata(&target) {
            if md.file_type().is_symlink() {
                bail!("refusing to overwrite symlink {}", target.display());
            }
            if md.file_type().is_file()
                && std::fs::read(&target).ok().as_deref() == Some(bytes.as_slice())
            {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if md.permissions().mode() & 0o777 != 0o600 {
                        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
                            .with_context(|| {
                            format!("setting 0600 permissions on {}", target.display())
                        })?;
                    }
                }
                continue;
            }
        }

        let seq = DNSSEC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = zone_dir.join(format!(".{file}.{}.{seq}.tmp", std::process::id()));
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .with_context(|| format!("creating temporary key file {}", tmp.display()))?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("creating temporary key file {}", tmp.display()))?;

        if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("writing {}", tmp.display()));
        }
        drop(f);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e)
                    .with_context(|| format!("setting 0600 permissions on {}", tmp.display()));
            }
        }
        if let Err(e) = std::fs::rename(&tmp, &target) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e)
                .with_context(|| format!("renaming {} to {}", tmp.display(), target.display()));
        }
        changed = true;
    }

    Ok(changed)
}

/// Reconcile only paths present in a trusted local disk snapshot. The same operation
/// in reverse restores overwritten and pruned files and removes newly installed keys.
fn reconcile_dnssec_keys(
    state_dir: &Path,
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Result<()> {
    write_dnssec_keys(state_dir, after)?;
    let root = state_dir.join("dnssec");
    for rel in before.keys().filter(|k| !after.contains_key(*k)) {
        let (zone, file) = validate_dnssec_rel_path(rel)?;
        let dir = root.join(zone);
        let target = dir.join(file);
        if !root.symlink_metadata()?.is_dir()
            || !dir.symlink_metadata()?.is_dir()
            || !target.symlink_metadata()?.is_file()
        {
            bail!("unsafe DNSSEC deletion target {rel:?}");
        }
        std::fs::remove_file(&target).with_context(|| format!("removing retired key {rel}"))?;
        let _ = std::fs::remove_dir(dir);
    }
    Ok(())
}

/// A missing zone is not permission to delete a local key set. Require complete
/// manifests, including every private file the signer will open (no symlink fallback).
fn changed_key_dirs(
    state_dir: &Path,
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Result<BTreeSet<PathBuf>> {
    let mut changed = BTreeSet::new();
    for rel in before.keys().chain(after.keys()) {
        let (zone, _) = validate_dnssec_rel_path(rel)?;
        if !after.contains_key(&format!("{zone}/keys.json")) {
            bail!("missing DNSSEC key manifest for {zone}");
        }
        if before.get(rel) != after.get(rel) {
            changed.insert(state_dir.join("dnssec").join(zone));
        }
    }
    for (rel, encoded) in after {
        let (zone, file) = validate_dnssec_rel_path(rel)?;
        if file == "keys.json" {
            let meta: serde_json::Value =
                serde_json::from_slice(&BASE64_STANDARD.decode(encoded)?)?;
            for key in meta["keys"].as_array().context("missing DNSSEC keys")? {
                let id = key["id"].as_str().context("missing DNSSEC key id")?;
                if !after.contains_key(&format!("{zone}/{id}.pkcs8")) {
                    bail!("incomplete DNSSEC key set for {zone}");
                }
            }
        }
    }
    Ok(changed)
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
    /// Base64-encoded DNSSEC key files under `state_dir/dnssec/<zone>/<file>`, populated only
    /// when `cluster.sync.sync_dnssec_keys` is enabled.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dnssec_keys: BTreeMap<String, String>,
}

/// Body of a peer temporary-rules sync push (`POST /api/v1/cluster/sync/temp-rules`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TempRulesPayload {
    /// Sender node name.
    pub node: String,
    /// Active temporary rules on the sender.
    #[schemars(with = "Vec<serde_json::Value>")]
    pub rules: Vec<warren_dns_data::temp_rules::TempRule>,
    /// Monotonically increasing sender generation; receivers ignore stale generations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// Original identities and observed ids, absent on legacy peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<serde_json::Value>")]
    pub context: Option<TempContext>,
}

impl TempRulesPayload {
    fn capture(node: String, store: &TempRules) -> Self {
        let (generation, rules, context) = store.sync_snapshot(&node);
        Self {
            node,
            rules,
            generation: Some(generation),
            context: Some(context),
        }
    }
}

/// Outcome of applying a peer temporary-rules sync payload on the receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TempRulesReceiveResult {
    pub applied: bool,
    pub stale: bool,
    pub added: usize,
    pub removed: usize,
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
    /// `unknown`, `in_sync`, `drift`, `stale`, `conflict`, `error`.
    pub status: String,
    pub error: Option<String>,
    /// Unix seconds of the most recent comparable peer hash, including mismatches.
    pub observed_at: Option<u64>,
    /// Last agreement, not evidence of current agreement.
    pub last_ok: Option<u64>,
}

impl PeerSync {
    fn observe(&mut self, ours: &str, theirs: &str) {
        self.observed_at = Some(now());
        self.hash = Some(theirs.into());
        self.error = None;
        if ours == theirs {
            self.status = "in_sync".into();
            self.last_ok = self.observed_at;
        } else {
            self.status = "drift".into();
        }
    }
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
    /// Previously peered, but now no peers with a peer token file still configured.
    pub missing_peers: bool,
    /// Whether `state_dir/dnssec/` key files are included in authenticated peer sync.
    pub sync_dnssec_keys: bool,
    pub last_push: Option<u64>,
    pub last_receive: Option<u64>,
    pub peers: Vec<PeerSync>,
    pub conflicts: Vec<Conflict>,
}

#[derive(Default, Serialize, Deserialize)]
struct Persisted {
    history: VecDeque<String>,
    /// Absent in legacy history files.
    had_peers: Option<bool>,
}

#[derive(Default, Clone)]
struct TempSyncTarget {
    enabled: bool,
    node: String,
    peers: Vec<String>,
    peer_token_file: Option<PathBuf>,
}

#[derive(Default)]
struct SyncState {
    persisted: Persisted,
    missing_peers: bool,
    /// Ignore checks started before a change of shared hash or peer configuration.
    reset_at: Option<Instant>,
    loaded_from: Option<PathBuf>,
    dirty_since: Option<Instant>,
    retry_at: Option<Instant>,
    retry_backoff_secs: u64,
    last_push: Option<u64>,
    last_receive: Option<u64>,
    peers: BTreeMap<String, PeerSync>,
    conflicts: Vec<Conflict>,
    /// Last disk hash seen by the file poller.
    disk_hash: Option<String>,
    /// Last stat-only metadata snapshot seen by the file poller.
    disk_meta: Option<DiskMeta>,
    /// Cached peer settings for best-effort `temp_rules` replication.
    temp_target: TempSyncTarget,
    /// Cached `cluster.sync.sync_dnssec_keys` flag from the last reload.
    sync_dnssec_keys: bool,
    /// Cached `server.state_dir` from the last reload (for `hash()` without `&Config`).
    state_dir: Option<PathBuf>,
}

impl SyncState {
    fn peer(&mut self, url: &str) -> &mut PeerSync {
        self.peers.entry(url.into()).or_insert_with(|| PeerSync {
            url: url.into(),
            status: "unknown".into(),
            ..Default::default()
        })
    }

    /// Remove every conflict associated with `url` or `node` (matching across both peer URLs and
    /// learned peer node hostnames so outgoing and incoming conflict keys stay consistent).
    fn clear_conflicts_for(&mut self, url: Option<&str>, node: Option<&str>) {
        let mut keys: Vec<String> = Vec::new();
        if let Some(u) = url {
            keys.push(u.to_string());
            if let Some(n) = self.peers.get(u).and_then(|p| p.node.as_ref()) {
                keys.push(n.clone());
            }
        }
        if let Some(n) = node {
            keys.push(n.to_string());
            for (u, p) in &self.peers {
                if p.node.as_deref() == Some(n) {
                    keys.push(u.clone());
                }
            }
        }
        self.conflicts
            .retain(|c| !keys.iter().any(|k| k == &c.peer));
    }

    /// Prefer the configured peer URL whose `node` matches `node`, falling back to `node`.
    fn canonical_peer_for_node(&self, node: &str) -> String {
        self.peers
            .iter()
            .find_map(|(u, p)| (p.node.as_deref() == Some(node)).then(|| u.clone()))
            .unwrap_or_else(|| node.to_string())
    }

    fn schedule_retry(&mut self, now: Instant) -> u64 {
        let next = if self.retry_backoff_secs == 0 {
            RETRY_MIN_SECS
        } else {
            (self.retry_backoff_secs * 2).min(RETRY_MAX_SECS)
        };
        self.retry_backoff_secs = next;
        self.retry_at = Some(now + Duration::from_secs(next));
        next
    }

    fn clear_retry(&mut self) {
        self.retry_at = None;
        self.retry_backoff_secs = 0;
    }
}

struct PendingTempPush {
    peers: Vec<String>,
    token: String,
    payload: TempRulesPayload,
}

pub struct ConfigSync {
    path: Option<PathBuf>,
    state: Mutex<SyncState>,
    /// Serializes config writes (API edits, peer pushes, pulls).
    pub write_lock: tokio::sync::Mutex<()>,
    /// Serializes outbound `temp_rules` fan-outs so older pushes cannot overtake newer ones.
    temp_push_lock: Arc<tokio::sync::Mutex<()>>,
    /// Coalesced latest outbound `temp_rules` snapshot waiting for the serialized push worker.
    temp_push_pending: Arc<Mutex<Option<PendingTempPush>>>,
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
        .unwrap_or_else(warren_observability::alerts::hostname)
}

/// Peer token from `cluster.peer_token_file` (relative to the config dir). Never logged.
pub fn peer_token(cfg: &Config, config_path: Option<&Path>) -> Option<String> {
    let f = cfg.cluster.peer_token_file.as_ref()?;
    let p = if f.is_absolute() {
        f.clone()
    } else {
        warren_plugins::base_dir(config_path).join(f)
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
    /// `in_sync`, `applied`, `drift`, `conflict`, `error`, `skipped`.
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
            temp_push_lock: Arc::new(tokio::sync::Mutex::new(())),
            temp_push_pending: Arc::new(Mutex::new(None)),
            client,
        }
    }

    fn state_file(cfg: &Config) -> PathBuf {
        cfg.server.state_dir.join("config-sync.json")
    }

    fn remember(&self, st: &mut SyncState, cfg: &Config, hashes: &[String]) {
        let f = Self::state_file(cfg);
        let mut peered = !cfg.cluster.peers.is_empty() || st.persisted.had_peers == Some(true);
        if st.loaded_from.as_ref() != Some(&f) {
            st.loaded_from = Some(f.clone());
            st.persisted = std::fs::read_to_string(&f)
                .and_then(|s| serde_json::from_str::<Persisted>(&s).map_err(std::io::Error::other))
                .unwrap_or_default();
            // Upgrade: hash history alone proves nothing about peering. Consult
            // retained local snapshots once, never restore files or peer URLs.
            if !peered && st.persisted.had_peers.is_none() && cfg.cluster.peer_token_file.is_some()
            {
                let store = crate::snapshot::SnapshotStore::new(&cfg.server.state_dir);
                peered = store.list().unwrap_or_default().iter().any(|m| {
                    store
                        .get(&m.id)
                        .and_then(|s| s.config())
                        .is_ok_and(|c| !c.cluster.peers.is_empty())
                });
            }
        }
        peered |= st.persisted.had_peers == Some(true);
        let mut changed = st.persisted.had_peers.replace(peered) != Some(peered);
        let history = &mut st.persisted.history;
        for h in hashes {
            if !history.contains(h) {
                history.push_back(h.clone());
                changed = true;
            }
        }
        while history.len() > HISTORY_MAX {
            history.pop_front();
        }
        if changed {
            let body = serde_json::to_string(&st.persisted).unwrap_or_default();
            let tmp = f.with_extension("json.tmp");
            if let Err(e) = std::fs::write(&tmp, body).and_then(|_| std::fs::rename(&tmp, &f)) {
                tracing::warn!("config sync: saving {}: {e}", f.display());
            }
        }
    }

    fn current(&self) -> Result<CurrentSync> {
        let (sync_dnssec_keys, state_dir) = {
            let st = self.state.lock().unwrap();
            (st.sync_dnssec_keys, st.state_dir.clone())
        };
        let path = self
            .path
            .as_ref()
            .context("server started without a config path")?;
        let (dir, files) = shared_files(path)?;
        let dnssec_keys = match (sync_dnssec_keys, state_dir.as_deref()) {
            (true, Some(sd)) => read_dnssec_keys(sd)?,
            _ => BTreeMap::new(),
        };
        let hash = shared_hash_with_dnssec(&files, &dnssec_keys, sync_dnssec_keys);
        Ok(CurrentSync {
            dir,
            files,
            dnssec_keys,
            hash,
        })
    }

    fn current_for(&self, cfg: &Config) -> Result<CurrentSync> {
        let path = self
            .path
            .as_ref()
            .context("server started without a config path")?;
        let (dir, files) = shared_files(path)?;
        let dnssec_keys = if cfg.cluster.sync.sync_dnssec_keys {
            read_dnssec_keys(&cfg.server.state_dir)?
        } else {
            BTreeMap::new()
        };
        let hash = shared_hash_with_dnssec(&files, &dnssec_keys, cfg.cluster.sync.sync_dnssec_keys);
        Ok(CurrentSync {
            dir,
            files,
            dnssec_keys,
            hash,
        })
    }

    /// Current shared-config hash (empty without a config path).
    pub fn hash(&self) -> String {
        self.current().map(|c| c.hash).unwrap_or_default()
    }

    /// Current shared-config hash computed explicitly against `cfg`.
    pub fn hash_for(&self, cfg: &Config) -> String {
        self.current_for(cfg).map(|c| c.hash).unwrap_or_default()
    }

    /// Readiness signal from the last successful reload, without polling peers or disk.
    pub fn missing_peers(&self) -> bool {
        self.state.lock().unwrap().missing_peers
    }

    /// Called after every successful (re)load. Records the hash and, in auto mode, schedules a
    /// push unless the change came from a peer.
    pub fn note_reload(&self, cfg: &Config, source: &str) {
        if cfg.cluster.sync.mode != SyncMode::Off {
            warn_plain_http_peers(&cfg.cluster.peers);
        }
        let hash = self.current_for(cfg).ok().map(|c| c.hash);
        let meta = self.path.as_deref().and_then(|p| read_disk_meta(p).ok());
        let mut st = self.state.lock().unwrap();
        let target = TempSyncTarget {
            enabled: cfg.cluster.sync.mode != SyncMode::Off && cfg.cluster.sync.sync_temp_rules,
            node: node_name(cfg),
            peers: cfg.cluster.peers.clone(),
            peer_token_file: cfg.cluster.peer_token_file.clone(),
        };
        let peers_changed = st.temp_target.peers != target.peers;
        let known = hash.is_some() && st.disk_hash == hash;
        if st.state_dir.is_some()
            && (!known
                || peers_changed
                || st.temp_target.node != target.node
                || st.temp_target.peer_token_file != target.peer_token_file
                || st.sync_dnssec_keys != cfg.cluster.sync.sync_dnssec_keys
                || st.state_dir.as_ref() != Some(&cfg.server.state_dir))
        {
            st.reset_at = Some(Instant::now());
            if peers_changed {
                st.peers.clear();
                st.conflicts.clear();
            } else {
                // Retain the node-to-URL mapping for incoming conflict resolution.
                for p in st.peers.values_mut() {
                    p.status = "unknown".into();
                    p.error = None;
                    p.hash = None;
                    p.observed_at = None;
                }
            }
        }
        if cfg.cluster.sync.mode != SyncMode::Auto || peers_changed {
            st.dirty_since = None;
            st.clear_retry();
        }
        st.temp_target = target;
        st.sync_dnssec_keys = cfg.cluster.sync.sync_dnssec_keys;
        st.state_dir = Some(cfg.server.state_dir.clone());
        self.remember(&mut st, cfg, hash.as_slice());
        let missing = st.persisted.had_peers == Some(true)
            && cfg.cluster.peers.is_empty()
            && cfg.cluster.peer_token_file.is_some();
        if missing != st.missing_peers {
            use warren_observability::alerts::{self, Priority};
            st.missing_peers = missing;
            if missing {
                let warning = "Previously configured cluster.peers is empty; check local.jsonc";
                tracing::warn!("{warning}");
                alerts::fire(
                    "cluster:missing_peers",
                    "Cluster peers missing",
                    warning,
                    Priority::High,
                );
            } else {
                alerts::resolved("cluster:missing_peers");
            }
        }
        // Only a change of the shared files triggers a push (a local.jsonc edit or a plain
        // reload does not).
        let Some(h) = hash else { return };
        st.disk_hash = Some(h);
        st.disk_meta = meta;
        let from_peer = source.starts_with("peer");
        if cfg.cluster.sync.mode == SyncMode::Auto
            && !from_peer
            && source != "start"
            && !known
            && !cfg.cluster.peers.is_empty()
        {
            st.dirty_since = Some(Instant::now());
            st.clear_retry();
        }
    }

    fn payload(&self, cfg: &Config, force: bool) -> Result<Payload> {
        let CurrentSync {
            dir,
            files,
            dnssec_keys,
            hash,
        } = self.current_for(cfg)?;
        let mut st = self.state.lock().unwrap();
        self.remember(&mut st, cfg, std::slice::from_ref(&hash));
        Ok(Payload {
            node: node_name(cfg),
            dir,
            files,
            hash,
            history: st.persisted.history.iter().cloned().collect(),
            force,
            dnssec_keys,
        })
    }

    pub fn status(&self, cfg: &Config) -> SyncStatus {
        let hash = self.hash_for(cfg);
        let st = self.state.lock().unwrap();
        // Match readiness's three missed rounds, including the floor for short intervals.
        let ttl = cfg.cluster.interval_secs.max(10).saturating_mul(3);
        let at = now();
        let peers = cfg
            .cluster
            .peers
            .iter()
            .map(|u| {
                let mut p = st.peers.get(u).cloned().unwrap_or_else(|| PeerSync {
                    url: u.clone(),
                    status: "unknown".into(),
                    ..Default::default()
                });
                if matches!(p.status.as_str(), "in_sync" | "drift")
                    && (p.observed_at.is_none_or(|t| t > at || at - t > ttl)
                        || hash.is_empty()
                        || (p.hash.as_ref() == Some(&hash)) != (p.status == "in_sync"))
                {
                    p.status = "stale".into();
                }
                p
            })
            .collect();
        SyncStatus {
            mode: cfg.cluster.sync.mode,
            node: node_name(cfg),
            hash,
            pending: st.dirty_since.is_some() || st.retry_at.is_some(),
            token_configured: peer_token(cfg, self.path.as_deref()).is_some(),
            missing_peers: st.missing_peers,
            sync_dnssec_keys: cfg.cluster.sync.sync_dnssec_keys,
            last_push: st.last_push,
            last_receive: st.last_receive,
            peers,
            conflicts: st.conflicts.clone(),
        }
    }

    /// Record a peer's hash seen by drift detection.
    pub fn observe_peer(&self, url: &str, hash: &str) {
        self.observe_check(Instant::now(), url, &self.hash(), Ok(Some(hash)));
    }

    pub(crate) fn observe_check(
        &self,
        started: Instant,
        url: &str,
        ours: &str,
        result: Result<Option<&str>, &str>,
    ) {
        let mut st = self.state.lock().unwrap();
        if st.reset_at.is_some_and(|t| started < t) {
            return;
        }
        let p = st.peer(url);
        match result {
            Ok(Some(hash)) if !ours.is_empty() && !hash.is_empty() => {
                p.observe(ours, hash);
                if ours == hash {
                    st.clear_conflicts_for(Some(url), None);
                }
            }
            Ok(_) => {
                p.status = "unknown".into();
                p.error = None;
            }
            Err(error) => {
                p.status = "error".into();
                p.error = Some(error.into());
            }
        }
    }

    /// Replicate the current active `temp_rules` snapshot to every peer in the background.
    /// No-op when `cluster.sync.sync_temp_rules` is false, `cluster.sync.mode == off`,
    /// `cluster.peers` is empty, or no peer token is available.
    ///
    /// Outbound pushes are serialized and coalesced so an older snapshot can never overtake a
    /// newer one on the sender side.
    pub fn push_temp_rules(&self, store: &TempRules) {
        let target = self.state.lock().unwrap().temp_target.clone();
        if !target.enabled || target.peers.is_empty() {
            return;
        }
        let Some(token) = read_token_file(target.peer_token_file.as_deref(), self.path.as_deref())
        else {
            tracing::debug!("temp_rules sync skipped: cluster.peer_token_file is not set or empty");
            return;
        };
        {
            let mut slot = self.temp_push_pending.lock().unwrap();
            *slot = Some(PendingTempPush {
                peers: target.peers,
                token,
                payload: TempRulesPayload::capture(target.node, store),
            });
        }
        let lock = self.temp_push_lock.clone();
        let pending = self.temp_push_pending.clone();
        let client = self.client.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _guard = lock.lock().await;
                loop {
                    let next = pending.lock().unwrap().take();
                    let Some(job) = next else {
                        break;
                    };
                    for (peer, res) in
                        fan_out_temp_rules(&client, &job.peers, &job.token, &job.payload).await
                    {
                        if let Err(e) = res {
                            tracing::warn!(peer, "temp_rules sync push failed: {e}");
                        }
                    }
                }
            });
        }
    }

    /// Push active `temp_rules` to every peer and await the per-peer results.
    pub async fn push_temp_rules_now(
        &self,
        cfg: &Config,
        store: &TempRules,
    ) -> Vec<(String, std::result::Result<(), String>)> {
        if cfg.cluster.sync.mode == SyncMode::Off
            || !cfg.cluster.sync.sync_temp_rules
            || cfg.cluster.peers.is_empty()
        {
            return vec![];
        }
        let Some(token) = peer_token(cfg, self.path.as_deref()) else {
            return vec![];
        };
        let _guard = self.temp_push_lock.lock().await;
        self.temp_push_pending.lock().unwrap().take();
        let payload = TempRulesPayload::capture(node_name(cfg), store);
        fan_out_temp_rules(&self.client, &cfg.cluster.peers, &token, &payload).await
    }

    /// Merge one sender's snapshot; generations are ordered per sender, not across peers.
    pub fn receive_temp_rules(
        &self,
        store: &TempRules,
        payload: TempRulesPayload,
    ) -> TempRulesReceiveResult {
        let local = self.state.lock().unwrap().temp_target.node.clone();
        let merged = store.merge_peer(
            &local,
            payload.node,
            payload.generation,
            payload.rules,
            payload.context,
        );
        let (added, removed) = merged.unwrap_or_default();
        TempRulesReceiveResult {
            applied: merged.is_some(),
            stale: merged.is_none(),
            added,
            removed,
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
        {
            let mut st = self.state.lock().unwrap();
            st.dirty_since = None;
            st.retry_at = None;
        }
        let mut out = vec![];
        let mut had_transient_error = false;
        for peer in &cfg.cluster.peers {
            let r = self.push_one(peer, &token, &payload).await;
            let mut st = self.state.lock().unwrap();
            st.last_push = Some(now());
            let old_node = st.peers.get(peer).and_then(|p| p.node.clone());
            let p = st.peer(peer);
            let res = match r {
                Ok((node, hash, applied)) => {
                    p.node = Some(node.clone());
                    p.observe(&payload.hash, &hash);
                    let result = if applied {
                        "applied".into()
                    } else {
                        p.status.clone()
                    };
                    st.clear_conflicts_for(Some(peer), Some(&node));
                    if let Some(old) = old_node.as_deref() {
                        st.clear_conflicts_for(None, Some(old));
                    }
                    PushResult {
                        peer: peer.clone(),
                        result,
                        hash: Some(hash),
                        error: None,
                    }
                }
                Err(SyncError::Conflict { theirs, .. }) => {
                    p.status = "conflict".into();
                    p.observed_at = Some(now());
                    p.hash = Some(theirs.clone());
                    p.error = None;
                    tracing::warn!(
                        peer,
                        ours = payload.hash,
                        theirs,
                        "config sync conflict: peer changed since the last common version, not overwritten"
                    );
                    st.clear_conflicts_for(Some(peer), old_node.as_deref());
                    st.conflicts.push(Conflict {
                        peer: peer.clone(),
                        ours: payload.hash.clone(),
                        theirs: theirs.clone(),
                        direction: "push".into(),
                        at: now(),
                    });
                    warren_observability::alerts::fire(
                        format!("sync:{peer}"),
                        "Config sync conflict",
                        format!(
                            "{peer} has config {theirs} that this node never had. Resolve with push (force) or pull."
                        ),
                        warren_observability::alerts::Priority::High,
                    );
                    PushResult {
                        peer: peer.clone(),
                        result: "conflict".into(),
                        hash: Some(theirs),
                        error: None,
                    }
                }
                Err(e) => {
                    if matches!(e, SyncError::Other(_)) {
                        had_transient_error = true;
                    }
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
        {
            let mut st = self.state.lock().unwrap();
            if had_transient_error && cfg.cluster.sync.mode == SyncMode::Auto {
                let wait = st.schedule_retry(Instant::now());
                tracing::debug!(
                    retry_secs = wait,
                    "config sync: transient peer error, scheduling retry"
                );
            } else if !had_transient_error {
                st.clear_retry();
            }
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
            200 if v["hash"].as_str().is_some_and(|h| !h.is_empty()) => Ok((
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
        let _g = self.write_lock.lock().await;
        let cfg = server.resolver.config();
        if cfg.cluster.sync.mode == SyncMode::Off {
            return Err(SyncError::Disabled(
                "cluster.sync.mode is off on this node".into(),
            ));
        }
        let path = self
            .path
            .as_deref()
            .context("server started without a config path")?;
        // Serialize with CLI edits from the fast-forward check through verification.
        // replace transfers this lock to the disk backup, including during rollback.
        let writer = WriteLock::acquire(path)?;
        let CurrentSync {
            dir,
            dnssec_keys: prior,
            hash: cur,
            ..
        } = self.current_for(&cfg)?;
        let hash_files = |files: &BTreeMap<String, String>| {
            shared_hash_with_dnssec(files, &p.dnssec_keys, cfg.cluster.sync.sync_dnssec_keys)
        };
        if hash_files(&p.files) != p.hash {
            return Err(SyncError::Invalid(
                "payload hash does not match its files".into(),
            ));
        }
        // Verify the sender's names above, but compare the result in our layout.
        // A directory's sole fragment becomes config.jsonc on a single-file node.
        let expected_hash = if !dir && p.files.len() == 1 && !p.files.contains_key(SINGLE) {
            let text = p.files.values().next().unwrap();
            hash_files(&BTreeMap::from([(SINGLE.to_owned(), text.clone())]))
        } else {
            p.hash.clone()
        };
        match decide(&cur, &expected_hash, &p.history, p.force) {
            Decision::Noop => {
                let mut st = self.state.lock().unwrap();
                self.remember(&mut st, &cfg, std::slice::from_ref(&cur));
                st.clear_conflicts_for(None, Some(&p.node));
                return Ok((false, cur));
            }
            Decision::Conflict => {
                let mut st = self.state.lock().unwrap();
                let peer_key = st.canonical_peer_for_node(&p.node);
                st.clear_conflicts_for(Some(&peer_key), Some(&p.node));
                st.conflicts.push(Conflict {
                    peer: peer_key,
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
        // Full new source set: the peer's shared files + our own local.jsonc.
        let (_, old) = crate::snapshot::read_sources(path)?;
        let mut write_set = if dir {
            for n in p.files.keys() {
                warren_config::edit::check_name(n)
                    .map_err(|e| SyncError::Invalid(e.to_string()))?;
                if n == LOCAL_FILE {
                    return Err(SyncError::Invalid(
                        "payload must not contain local.jsonc".into(),
                    ));
                }
            }
            p.files
        } else {
            if p.files.len() != 1 {
                return Err(SyncError::Invalid(
                    "this node has a single-file config; the peer sent several files".into(),
                ));
            }
            let name = old.keys().next().cloned().context("no config file")?;
            BTreeMap::from([(name, p.files.into_values().next().unwrap())])
        };
        if dir {
            crate::snapshot::preserve_local(&mut write_set, &old);
        } else {
            // A single-file sibling participates in validation only.
            let sibling = local_path(path);
            if sibling.is_file() {
                let text = std::fs::read_to_string(sibling).context("reading local.jsonc")?;
                write_set.insert(LOCAL_FILE.into(), text);
            }
        }
        warren_config::edit::validate(&write_set).map_err(|e| {
            SyncError::Invalid(format!("peer config does not validate here: {e:#}"))
        })?;
        if !dir {
            write_set.remove(LOCAL_FILE);
        }
        let sd = &cfg.server.state_dir;
        let sync_keys = cfg.cluster.sync.sync_dnssec_keys && !p.dnssec_keys.is_empty();
        let changed = if sync_keys {
            changed_key_dirs(sd, &prior, &p.dnssec_keys)
                .map_err(|e| SyncError::Invalid(format!("invalid DNSSEC keys: {e:#}")))?
        } else {
            BTreeSet::new()
        };
        let zones = server.resolver.zones();
        let affected = |z: &Arc<warren_zones::ZoneData>| {
            z.config.enabled
                && z.kind == ZoneKind::Primary
                && z.config.dnssec.enabled
                && changed.contains(&dnssec::resolve_key_dir(&z.apex, &z.config.dnssec, sd))
        };
        let previous: Vec<_> = zones.list_zones().into_iter().filter(affected).collect();
        let backup = writer.replace(dir, &write_set, &Sibling::Untracked, Some(&old))?;
        let apply: Result<()> = async {
            if sync_keys {
                reconcile_dnssec_keys(sd, &prior, &p.dnssec_keys)?;
            }
            server.reload_with_reason(source).await?;
            // A key-only edit doesn't invalidate zone sources. Sign the live variants,
            // not a new store built from config (which could discard dynamic updates).
            for zone in zones.list_zones().into_iter().filter(affected) {
                let key = warren_zones::zone_key(&zone.config);
                dnssec::sign_and_apply_by_key(zones, &key, sd, now())
                    .with_context(|| format!("signing {key} with synced keys"))?;
            }
            if self.current_for(&server.resolver.config())?.hash != expected_hash {
                bail!("post-reload shared hash differs from expected config");
            }
            Ok(())
        }
        .await;
        if let Err(e) = apply {
            if sync_keys
                && let Err(err) = read_dnssec_keys(sd)
                    .and_then(|current| reconcile_dnssec_keys(sd, &current, &prior))
            {
                tracing::error!("restoring DNSSEC keys after failed sync: {err:#}");
            }
            let err = backup.revert(e.context("peer sync failed"));
            let reverted = server.reload_with_reason("peer: revert failed sync").await;
            for zone in previous {
                zones.put_zone_data((*zone).clone());
            }
            reverted
                .with_context(|| format!("{err:#}; reloading previous config after failed sync"))?;
            return Err(SyncError::Invalid(format!("{err:#}")));
        }
        let mut st = self.state.lock().unwrap();
        let cfg = server.resolver.config();
        self.remember(&mut st, &cfg, &p.history);
        st.last_receive = Some(now());
        st.clear_conflicts_for(None, Some(&p.node));
        st.dirty_since = None;
        st.clear_retry();
        tracing::info!(
            peer = p.node,
            hash = expected_hash,
            "config synced from peer"
        );
        Ok((true, expected_hash))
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
        let started = Instant::now();
        let fetched: Result<Payload> = async {
            let resp = self
                .client
                .get(&url)
                .bearer_auth(&token)
                .send()
                .await?
                .error_for_status()?;
            Ok(serde_json::from_slice(&resp.bytes().await?)?)
        }
        .await;
        let mut p = fetched.map_err(|e| {
            self.observe_check(started, &peer, "", Err(&format!("{e:#}")));
            SyncError::Other(e)
        })?;
        p.force = true;
        let node = p.node.clone();
        let theirs = p.hash.clone();
        let (applied, hash) = self
            .receive(server, p, &format!("peer-pull:{node}"))
            .await?;
        {
            let mut st = self.state.lock().unwrap();
            let p = st.peer(&peer);
            p.node = Some(node.clone());
            p.observe(&hash, &theirs);
            st.clear_conflicts_for(Some(&peer), Some(&node));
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
        self.set_settings(server, Some(mode), None).await
    }

    /// Update `cluster.sync.mode` and/or `cluster.sync.sync_dnssec_keys` in this node's
    /// `local.jsonc` (created if missing) and reload.
    pub async fn set_settings(
        &self,
        server: &crate::server::Server,
        mode: Option<SyncMode>,
        sync_dnssec_keys: Option<bool>,
    ) -> Result<(), SyncError> {
        if mode.is_none() && sync_dnssec_keys.is_none() {
            return Err(SyncError::Invalid(
                "specify at least one of `mode` or `sync_dnssec_keys`".into(),
            ));
        }
        let path = self
            .path
            .clone()
            .context("server started without a config path")?;
        let _g = self.write_lock.lock().await;
        let lp = local_path(&path);
        let writer = WriteLock::acquire(&path)?;
        let (dir, old) = crate::snapshot::read_sources(&path)?;
        let local = match std::fs::read_to_string(&lp) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                "// Node-local settings (never synced to peers).\n{}\n".into()
            }
            Err(e) => {
                return Err(SyncError::Other(anyhow::anyhow!(
                    "reading {}: {e}",
                    lp.display()
                )));
            }
        };
        let mut files = BTreeMap::from([(LOCAL_FILE.to_string(), local)]);
        if let Some(mode) = mode {
            let v = serde_json::to_value(mode).unwrap_or_default();
            files = warren_config::edit::set_section(&files, &["cluster", "sync"], "mode", &v)?;
        }
        if let Some(sdk) = sync_dnssec_keys {
            files = warren_config::edit::set_section(
                &files,
                &["cluster", "sync"],
                "sync_dnssec_keys",
                &serde_json::Value::Bool(sdk),
            )?;
        }
        let mut all = old.clone();
        all.extend(files);
        warren_config::edit::validate(&all).map_err(|e| SyncError::Invalid(format!("{e:#}")))?;
        let sibling = if dir || lp == path {
            Sibling::Untracked
        } else {
            Sibling::Present(all.remove(LOCAL_FILE).unwrap())
        };
        let backup = writer.replace(dir, &all, &sibling, Some(&old))?;
        if let Err(e) = server.reload_with_reason("api: sync mode").await {
            let e = backup.revert(e);
            let _ = server.reload_with_reason("api: revert sync mode").await;
            return Err(SyncError::Invalid(format!("{e:#}")));
        }
        Ok(())
    }

    /// One tick of the background loop: file polling and debounced auto push.
    async fn tick(&self, server: &crate::server::Server) {
        let cfg = server.resolver.config();
        if cfg.cluster.sync.mode != SyncMode::Auto {
            let mut st = self.state.lock().unwrap();
            st.dirty_since = None;
            st.clear_retry();
            return;
        }
        let debounce = Duration::from_millis(cfg.cluster.sync.debounce_ms);
        if cfg.cluster.sync.watch_files
            && let Some(path) = self.path.clone()
        {
            let prev_meta = self.state.lock().unwrap().disk_meta.clone();
            let sync_dnssec = cfg.cluster.sync.sync_dnssec_keys;
            let state_dir = cfg.server.state_dir.clone();
            let check =
                tokio::task::spawn_blocking(move || -> Result<Option<(DiskMeta, String)>> {
                    let meta = read_disk_meta(&path)?;
                    if prev_meta.as_ref() == Some(&meta) && !disk_meta_is_recent(&meta) {
                        return Ok(None);
                    }
                    let (_, files) = shared_files(&path)?;
                    let keys = if sync_dnssec {
                        read_dnssec_keys(&state_dir)?
                    } else {
                        BTreeMap::new()
                    };
                    let h = shared_hash_with_dnssec(&files, &keys, sync_dnssec);
                    Ok(Some((meta, h)))
                })
                .await;
            if let Ok(Ok(Some((meta, h)))) = check {
                let seen = self.state.lock().unwrap().disk_hash.clone();
                if seen.as_deref() == Some(h.as_str()) {
                    self.state.lock().unwrap().disk_meta = Some(meta);
                } else {
                    // Let editors finish writing, then reload (which schedules the push).
                    tokio::time::sleep(debounce).await;
                    let path2 = self.path.clone().unwrap();
                    let state_dir2 = cfg.server.state_dir.clone();
                    let recheck = tokio::task::spawn_blocking(move || {
                        let meta = read_disk_meta(&path2).ok();
                        let h = shared_files(&path2)
                            .and_then(|(_, f)| {
                                let keys = if sync_dnssec {
                                    read_dnssec_keys(&state_dir2)?
                                } else {
                                    BTreeMap::new()
                                };
                                Ok(shared_hash_with_dnssec(&f, &keys, sync_dnssec))
                            })
                            .ok();
                        (meta, h)
                    })
                    .await
                    .unwrap_or((None, None));
                    if recheck.1.as_deref() == Some(h.as_str()) {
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
                                let mut st = self.state.lock().unwrap();
                                st.disk_hash = Some(h);
                                st.disk_meta = recheck.0;
                            }
                        }
                    }
                    return;
                }
            }
        }
        if cfg.cluster.peers.is_empty() {
            let mut st = self.state.lock().unwrap();
            st.dirty_since = None;
            st.clear_retry();
            return;
        }
        let due = {
            let st = self.state.lock().unwrap();
            let now = Instant::now();
            st.dirty_since
                .is_some_and(|t| now.saturating_duration_since(t) >= debounce)
                || st.retry_at.is_some_and(|t| now >= t)
        };
        if due {
            match self.push_all(server, false).await {
                Ok(r) => tracing::info!(peers = r.len(), "config pushed to peers"),
                Err(SyncError::Disabled(m)) => {
                    let mut st = self.state.lock().unwrap();
                    st.dirty_since = None;
                    st.clear_retry();
                    tracing::warn!("config sync: {m}");
                }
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
        let interval = if server.resolver.config().cluster.peers.is_empty() {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(250)
        };
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(interval) => {}
        }
        server.sync.tick(&server).await;
    }
}

/// True when `url` uses plain `http://` targeting a non-loopback host.
pub(crate) fn is_plain_http_non_loopback(url: &str) -> bool {
    let trimmed = url.trim();
    let Some(rest) = trimmed
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .map(|_| &trimmed[7..])
    else {
        return false;
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(after_open) = hostport.strip_prefix('[') {
        after_open.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    if host.is_empty() || host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !ip.is_loopback();
    }
    true
}

fn warn_plain_http_peers(peers: &[String]) {
    for peer in peers {
        if is_plain_http_non_loopback(peer) {
            tracing::warn!(
                peer = %peer,
                "cluster peer uses plain http:// over a non-loopback host; peer sync transmits admin bearer tokens, configs, and optional DNSSEC keys — use https:// or an encrypted private tunnel"
            );
        }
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

fn read_token_file(file: Option<&Path>, config_path: Option<&Path>) -> Option<String> {
    let f = file?;
    let p = if f.is_absolute() {
        f.to_path_buf()
    } else {
        warren_plugins::base_dir(config_path).join(f)
    };
    std::fs::read_to_string(&p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

async fn fan_out_temp_rules(
    client: &reqwest::Client,
    peers: &[String],
    token: &str,
    payload: &TempRulesPayload,
) -> Vec<(String, std::result::Result<(), String>)> {
    let body = match serde_json::to_vec(payload) {
        Ok(b) => b,
        Err(e) => {
            let msg = e.to_string();
            return peers
                .iter()
                .map(|p| (p.clone(), Err(msg.clone())))
                .collect();
        }
    };
    let futs = peers.iter().map(|peer| {
        let url = format!(
            "{}/api/v1/cluster/sync/temp-rules",
            peer.trim_end_matches('/')
        );
        let body = body.clone();
        let peer = peer.clone();
        async move {
            let res = match client
                .post(&url)
                .bearer_auth(token)
                .header("content-type", "application/json")
                .body(body)
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => Ok(()),
                Ok(r) => Err(format!("HTTP {}", r.status().as_u16())),
                Err(e) => Err(e.to_string()),
            };
            (peer, res)
        }
    });
    futures::future::join_all(futs).await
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

    #[tokio::test]
    async fn peer_receive_excludes_cli_edits_through_reload() {
        use std::task::{Context, Wake, Waker};

        // Probe synchronously when reload emits its event, before receive checks the hash.
        struct CliProbe {
            path: PathBuf,
            blocked: std::sync::OnceLock<bool>,
        }
        impl Wake for CliProbe {
            fn wake(self: Arc<Self>) {
                self.blocked
                    .get_or_init(|| WriteLock::acquire(&self.path).is_err());
            }
        }

        let d = std::env::temp_dir().join(format!("warren-sync-lock-{}", std::process::id()));
        let path = d.join("cfg");
        std::fs::create_dir_all(&path).unwrap();
        let local = path.join(LOCAL_FILE);
        let settings = serde_json::json!({
            "server": {"listen": ["127.0.0.1:0"], "http_listen": null,
                       "state_dir": d, "control_socket": d.join("c.sock")}
        });
        std::fs::write(&local, settings.to_string()).unwrap();
        let ino = file_ino(&local.metadata().unwrap());
        std::fs::write(
            path.join(SINGLE),
            r#"{"upstream":{"servers":["udp://127.0.0.1:9"]}}"#,
        )
        .unwrap();
        let cfg = Config::load(&path).unwrap();
        let server = crate::server::Server::start_with(cfg, Some(path.clone()), Default::default())
            .await
            .unwrap();
        let mut peer = server.sync.export(&server.resolver.config()).unwrap();
        peer.files
            .get_mut(SINGLE)
            .unwrap()
            .push_str("\n// peer edit\n");
        peer.hash = shared_hash(&peer.files);

        let expected = peer.hash.clone();
        let probe = Arc::new(CliProbe {
            path: path.clone(),
            blocked: Default::default(),
        });
        let waker = Waker::from(probe.clone());
        let mut events = server.events_tx.subscribe();
        let mut event = std::pin::pin!(events.recv());
        assert!(
            event
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let result = server
            .sync
            .receive(&server, peer, "peer:test")
            .await
            .unwrap();
        assert_eq!(
            probe.blocked.get(),
            Some(&true),
            "CLI must be locked out at reload"
        );
        assert_eq!(server.sync.hash(), expected);
        assert_eq!(result, (true, expected));
        assert_eq!(
            file_ino(&local.metadata().unwrap()),
            ino,
            "local overlay was rewritten"
        );
        WriteLock::acquire(&path).unwrap();
        server.shutdown().await;
        std::fs::remove_dir_all(d).unwrap();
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

    #[test]
    fn expired_peer_hashes_are_neither_agreement_nor_drift() {
        let d = std::env::temp_dir().join(format!("warren-sync-age-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("config.jsonc");
        std::fs::write(&path, "{}").unwrap();
        let sync = ConfigSync::new(Some(path));
        let mut cfg = Config::default();
        let url = "http://127.0.0.1:9000";
        cfg.cluster.peers.push(url.into());
        for hash in [sync.hash(), "different".into()] {
            sync.observe_peer(url, &hash);
            sync.state.lock().unwrap().peer(url).observed_at = Some(1);
            let peer = &sync.status(&cfg).peers[0];
            assert_eq!(peer.status, "stale");
            assert_eq!(peer.hash.as_ref(), Some(&hash));
        }
        sync.observe_peer(url, &sync.hash());
        sync.observe_check(Instant::now(), url, &sync.hash(), Ok(None));
        assert_eq!(sync.status(&cfg).peers[0].status, "unknown");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn conflict_clears_across_node_name_and_peer_url() {
        let d =
            std::env::temp_dir().join(format!("warren-sync-conflict-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let cfg_file = d.join("config.jsonc");
        std::fs::write(&cfg_file, "{}\n").unwrap();

        let sync = ConfigSync::new(Some(cfg_file));
        let ours = sync.hash();
        let url = "http://192.168.0.2:8053";

        // Peer URL learned node name "alpha", while an incoming receive recorded a conflict
        // keyed by node name "alpha".
        {
            let mut st = sync.state.lock().unwrap();
            st.peers.insert(
                url.into(),
                PeerSync {
                    url: url.into(),
                    node: Some("alpha".into()),
                    status: "conflict".into(),
                    ..Default::default()
                },
            );
            st.conflicts.push(Conflict {
                peer: "alpha".into(),
                ours: ours.clone(),
                theirs: "deadbeef".into(),
                direction: "receive".into(),
                at: 1,
            });
            assert_eq!(st.canonical_peer_for_node("alpha"), url);
        }

        // observe_peer(url, ours) must clear the conflict stored under node name "alpha".
        sync.observe_peer(url, &ours);
        assert!(sync.state.lock().unwrap().conflicts.is_empty());

        // Reverse: conflict stored under URL, cleared by node name via clear_conflicts_for.
        {
            let mut st = sync.state.lock().unwrap();
            st.conflicts.push(Conflict {
                peer: url.into(),
                ours: ours.clone(),
                theirs: "cafebabe".into(),
                direction: "push".into(),
                at: 2,
            });
            st.clear_conflicts_for(None, Some("alpha"));
            assert!(st.conflicts.is_empty());
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn retry_backoff_doubles_caps_and_resets() {
        let mut st = SyncState::default();
        let t0 = Instant::now();
        let mut waits = Vec::new();
        for _ in 0..6 {
            waits.push(st.schedule_retry(t0));
        }
        assert_eq!(waits, vec![5, 10, 20, 40, 60, 60]);
        assert!(st.retry_at.is_some());
        st.clear_retry();
        assert!(st.retry_at.is_none());
        assert_eq!(st.schedule_retry(t0), 5);
    }

    #[test]
    fn sync_config_sync_temp_rules_defaults_true() {
        let def = SyncConfig::default();
        assert!(def.sync_temp_rules);
        let parsed: SyncConfig = serde_json::from_str("{}").unwrap();
        assert!(parsed.sync_temp_rules);
        let off: SyncConfig = serde_json::from_str(r#"{"sync_temp_rules": false}"#).unwrap();
        assert!(!off.sync_temp_rules);
    }

    #[test]
    fn apply_temp_rules_is_idempotent_and_syncs_adds_and_removes() {
        use warren_dns_data::temp_rules::{TempAction, TempRule, TempRules};

        let store = TempRules::default();
        let exp = now() + 3600;
        let snapshot = vec![
            TempRule {
                id: 10,
                domain: "api.example.com".into(),
                action: TempAction::Allow,
                group: Some("lan".into()),
                client: None,
                expires_at: exp,
                reason: Some("triage".into()),
            },
            TempRule {
                id: 11,
                domain: "expired.example.com".into(),
                action: TempAction::Block,
                group: None,
                client: None,
                expires_at: now().saturating_sub(10),
                reason: None,
            },
        ];

        let sync = ConfigSync::new(None);
        let apply = |rules| {
            let result = sync.receive_temp_rules(
                &store,
                TempRulesPayload {
                    node: "legacy".into(),
                    rules,
                    generation: None,
                    context: None,
                },
            );
            (result.added, result.removed)
        };
        assert_eq!(apply(snapshot.clone()), (1, 0));
        assert_eq!(store.list().len(), 1);
        // Second identical snapshot is a no-op (idempotent).
        assert_eq!(apply(snapshot), (0, 0));
        // Empty snapshot removes the rule.
        assert_eq!(apply(vec![]), (0, 1));
        assert!(store.list().is_empty());
    }

    #[tokio::test]
    async fn push_temp_rules_now_posts_snapshot_and_skips_when_disabled() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let d = std::env::temp_dir().join(format!("warren-sync-temp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let tok_file = d.join("peer.tok");
        std::fs::write(&tok_file, "peer-secret-42\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = s.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdrs = String::from_utf8_lossy(&raw[..pos]);
                    let cl: usize = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if raw.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&raw).into_owned();
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
            req
        });

        let mut cfg = Config::default();
        cfg.cluster.node_name = Some("node-a".into());
        cfg.cluster.peers = vec![format!("http://{addr}")];
        cfg.cluster.peer_token_file = Some(tok_file);
        cfg.cluster.sync.mode = SyncMode::Auto;
        cfg.cluster.sync.sync_temp_rules = true;

        let sync = ConfigSync::new(None);
        let store = TempRules::default();
        store.add(
            "ads.example.com",
            warren_dns_data::temp_rules::TempAction::Allow,
            Some("lan".into()),
            Duration::from_secs(600),
        );
        let res = sync.push_temp_rules_now(&cfg, &store).await;
        assert_eq!(res.len(), 1);
        assert!(res[0].1.is_ok(), "{res:?}");

        let raw_req = srv.await.unwrap();
        assert!(raw_req.starts_with("POST /api/v1/cluster/sync/temp-rules "));
        assert!(
            raw_req.contains("authorization: Bearer peer-secret-42")
                || raw_req.contains("Authorization: Bearer peer-secret-42")
        );
        assert!(raw_req.contains("ads.example.com"));
        assert!(raw_req.contains("node-a"));
        assert!(raw_req.contains("\"generation\":"));

        // Disabled -> no-op.
        cfg.cluster.sync.sync_temp_rules = false;
        assert!(sync.push_temp_rules_now(&cfg, &store).await.is_empty());

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn receive_temp_rules_rejects_stale_and_duplicate_generations() {
        let sync = ConfigSync::new(None);
        let store = warren_dns_data::temp_rules::TempRules::default();
        let exp = now() + 600;
        let rule = |domain: &str| warren_dns_data::temp_rules::TempRule {
            id: 1,
            domain: domain.into(),
            action: warren_dns_data::temp_rules::TempAction::Allow,
            group: None,
            client: None,
            expires_at: exp,
            reason: None,
        };

        let r11 = sync.receive_temp_rules(
            &store,
            TempRulesPayload {
                node: "alpha".into(),
                context: None,
                rules: vec![rule("gen11.example")],
                generation: Some(11),
            },
        );
        assert_eq!(
            r11,
            TempRulesReceiveResult {
                applied: true,
                stale: false,
                added: 1,
                removed: 0,
            }
        );

        let r10 = sync.receive_temp_rules(
            &store,
            TempRulesPayload {
                node: "alpha".into(),
                context: None,
                rules: vec![rule("gen10.example")],
                generation: Some(10),
            },
        );
        assert_eq!(
            r10,
            TempRulesReceiveResult {
                applied: false,
                stale: true,
                added: 0,
                removed: 0,
            }
        );
        let live = store.list();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].domain, "gen11.example");

        let r11_dup = sync.receive_temp_rules(
            &store,
            TempRulesPayload {
                node: "alpha".into(),
                context: None,
                rules: vec![rule("gen11-dup.example")],
                generation: Some(11),
            },
        );
        assert!(r11_dup.stale && !r11_dup.applied);
        assert_eq!(store.list()[0].domain, "gen11.example");

        let r12 = sync.receive_temp_rules(
            &store,
            TempRulesPayload {
                node: "alpha".into(),
                context: None,
                rules: vec![rule("gen12.example")],
                generation: Some(12),
            },
        );
        assert!(r12.applied && !r12.stale);
        assert_eq!(store.list()[0].domain, "gen12.example");
        let mut other = TempRulesPayload {
            node: "beta".into(),
            rules: vec![rule("beta.example")],
            generation: Some(1),
            context: None,
        };
        assert_eq!(sync.receive_temp_rules(&store, other.clone()).added, 1);
        other.rules.clear();
        other.generation = None;
        assert!(sync.receive_temp_rules(&store, other.clone()).stale);
        assert!(store.lookup("beta.example", None).is_some());
        other.generation = Some(2);
        assert_eq!(sync.receive_temp_rules(&store, other).removed, 1);
        assert!(store.lookup("gen12.example", None).is_some());
    }

    #[test]
    fn dnssec_key_sync_roundtrip_and_path_traversal_rejection() {
        let base = std::env::temp_dir().join(format!(
            "warren-sync-dnssec-{}-{}",
            std::process::id(),
            DNSSEC_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        let src_state = base.join("src");
        let dst_state = base.join("dst");
        let cfg_file = base.join("warren.jsonc");
        std::fs::create_dir_all(src_state.join("dnssec/example.com")).unwrap();
        std::fs::create_dir_all(&dst_state).unwrap();
        std::fs::write(&cfg_file, "{}\n").unwrap();

        // Populate valid key files + ignored hidden/tmp files.
        let key_meta = br#"{"version":1,"zone":"example.com.","keys":[]}"#;
        let pkcs8_bytes = b"\x30\x81\x87fake-pkcs8-private-key-material";
        std::fs::write(src_state.join("dnssec/example.com/keys.json"), key_meta).unwrap();
        std::fs::write(
            src_state.join("dnssec/example.com/ksk-12345.pkcs8"),
            pkcs8_bytes,
        )
        .unwrap();
        std::fs::write(src_state.join("dnssec/example.com/.hidden"), b"ignore").unwrap();
        std::fs::write(src_state.join("dnssec/example.com/ksk.pkcs8.tmp"), b"tmp").unwrap();

        #[cfg(unix)]
        {
            let outside = base.join("outside.txt");
            std::fs::write(&outside, b"secret").unwrap();
            std::os::unix::fs::symlink(&outside, src_state.join("dnssec/example.com/link.pkcs8"))
                .unwrap();
        }

        // 1. Read skips hidden, tmp, and symlink entries; captures real key files.
        let keys = read_dnssec_keys(&src_state).unwrap();
        assert_eq!(
            keys.keys().collect::<Vec<_>>(),
            vec!["example.com/keys.json", "example.com/ksk-12345.pkcs8"]
        );

        // 2. Write creates 0700 dirs and 0600 files atomically, returning true on first write and false on repeat.
        assert!(write_dnssec_keys(&dst_state, &keys).unwrap());
        assert!(!write_dnssec_keys(&dst_state, &keys).unwrap());
        assert_eq!(
            std::fs::read(dst_state.join("dnssec/example.com/keys.json")).unwrap(),
            key_meta
        );
        assert_eq!(
            std::fs::read(dst_state.join("dnssec/example.com/ksk-12345.pkcs8")).unwrap(),
            pkcs8_bytes
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let root_mode = std::fs::metadata(dst_state.join("dnssec"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let zone_mode = std::fs::metadata(dst_state.join("dnssec/example.com"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let file_mode = std::fs::metadata(dst_state.join("dnssec/example.com/ksk-12345.pkcs8"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(root_mode, 0o700, "dnssec root dir must be 0700");
            assert_eq!(zone_mode, 0o700, "dnssec zone dir must be 0700");
            assert_eq!(file_mode, 0o600, "dnssec key file must be 0600");
        }

        // Round-trip read on dst matches src identically.
        assert_eq!(read_dnssec_keys(&dst_state).unwrap(), keys);

        // 3. Path traversal and malformed paths are rejected without writing anything.
        let payload_val = BASE64_STANDARD.encode(b"evil");
        for bad_path in [
            "../evil.pkcs8",
            "example.com/../../etc/passwd",
            "/etc/passwd",
            "singlefile",
            "a/b/c",
            "example.com/.hidden",
            "example.com/key.tmp",
            "example.com\\key.pkcs8",
            "",
        ] {
            let mut bad = BTreeMap::new();
            bad.insert(bad_path.to_string(), payload_val.clone());
            assert!(
                write_dnssec_keys(&dst_state, &bad).is_err(),
                "expected rejection for path {bad_path:?}"
            );
        }

        // 4. sync_hash is unchanged when sync_dnssec_keys == false, and changes when true.
        let (_, files) = shared_files(&cfg_file).unwrap();
        let plain_hash = shared_hash(&files);
        assert_eq!(shared_hash_with_dnssec(&files, &keys, false), plain_hash);
        let with_keys_hash = shared_hash_with_dnssec(&files, &keys, true);
        assert_ne!(with_keys_hash, plain_hash);

        let sync = ConfigSync::new(Some(cfg_file.clone()));
        let mut cfg = Config::default();
        cfg.server.state_dir = src_state.clone();
        cfg.cluster.sync.sync_dnssec_keys = false;
        sync.note_reload(&cfg, "start");
        assert_eq!(sync.hash(), plain_hash);
        assert!(!sync.status(&cfg).sync_dnssec_keys);
        assert!(sync.export(&cfg).unwrap().dnssec_keys.is_empty());

        cfg.cluster.sync.sync_dnssec_keys = true;
        sync.note_reload(&cfg, "start");
        assert_eq!(sync.hash(), with_keys_hash);
        assert!(sync.status(&cfg).sync_dnssec_keys);
        let exported = sync.export(&cfg).unwrap();
        assert_eq!(exported.dnssec_keys, keys);
        assert_eq!(exported.hash, with_keys_hash);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn plain_http_non_loopback_peer_detection() {
        assert!(!is_plain_http_non_loopback("https://peer.lan:8053"));
        assert!(!is_plain_http_non_loopback("http://127.0.0.1:8053"));
        assert!(!is_plain_http_non_loopback("http://[::1]:8053"));
        assert!(!is_plain_http_non_loopback("http://localhost:8053"));
        assert!(!is_plain_http_non_loopback("http://LOCALHOST/api"));

        assert!(is_plain_http_non_loopback("http://peer.lan:8053"));
        assert!(is_plain_http_non_loopback("http://192.168.1.10:8053"));
        assert!(is_plain_http_non_loopback("http://[fd00::10]:8053"));
        assert!(is_plain_http_non_loopback("HTTP://dietpi:8053/path"));
    }

    #[test]
    fn dnssec_key_rollback_restores_existing_and_removes_new_files() {
        let base =
            std::env::temp_dir().join(format!("warren-dnssec-rb-{}-{}", std::process::id(), now()));
        let _ = std::fs::remove_dir_all(&base);
        let zone_dir = base.join("dnssec").join("example.com");
        std::fs::create_dir_all(&zone_dir).unwrap();
        let existing = zone_dir.join("ksk-12345.pkcs8");
        std::fs::write(&existing, b"original-local-ksk").unwrap();

        let mut incoming = BTreeMap::new();
        incoming.insert(
            "example.com/ksk-12345.pkcs8".into(),
            BASE64_STANDARD.encode(b"peer-overwritten-ksk"),
        );
        incoming.insert(
            "newzone.test/zsk-12345.pkcs8".into(),
            BASE64_STANDARD.encode(b"peer-new-zsk"),
        );

        let prior = read_dnssec_keys(&base).unwrap();
        reconcile_dnssec_keys(&base, &prior, &incoming).unwrap();
        assert_eq!(std::fs::read(&existing).unwrap(), b"peer-overwritten-ksk");
        let created = base
            .join("dnssec")
            .join("newzone.test")
            .join("zsk-12345.pkcs8");
        assert!(created.exists());

        reconcile_dnssec_keys(&base, &incoming, &prior).unwrap();
        assert_eq!(std::fs::read(&existing).unwrap(), b"original-local-ksk");
        assert!(
            !created.exists(),
            "newly synced key file must be removed on rollback"
        );
        assert!(
            !base.join("dnssec").join("newzone.test").exists(),
            "empty newly created zone dir must be cleaned up on rollback"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "rolled-back key file must stay mode 0o600");
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
