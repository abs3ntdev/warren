//! Config snapshots (`snapshots`, `rollback`), the top-N queried-names counter
//! and the `diff` engine that compares answers between two configs.
//!
//! Snapshots live in `state_dir/snapshots/<id>.json`, where `id` is
//! `<unix_millis>-<hash>`. Each stores the raw source files (comments preserved)
//! so rollback restores exactly what was in git, plus the parsed-config hash.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use futures::StreamExt;
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use serde::{Deserialize, Serialize};

pub use warren_config::edit::read_sources;
use warren_config::{
    Config, LOCAL_FILE,
    edit::{DiskBackup, Sibling, WriteLock},
};
use warren_pipeline::Resolver;
pub use warren_pipeline::{TopEntry, TopNames};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Snapshots

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub created_at: u64,
    pub hash: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(flatten)]
    pub meta: SnapshotMeta,
    /// Whether the source was a directory of fragments.
    pub dir: bool,
    /// File name (relative to the config dir, or the file name) -> contents.
    pub files: BTreeMap<String, String>,
    // Private to local snapshots; never part of shared sources or snapshot GET.
    #[serde(default)]
    pub(crate) sibling: Sibling,
}

pub struct SnapshotStore {
    dir: PathBuf,
    /// Max snapshots kept (oldest pruned).
    keep: usize,
}

impl SnapshotStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            dir: state_dir.join("snapshots"),
            keep: 100,
        }
    }

    /// Record the config at `path` (already validated as `cfg`). Skips if the
    /// newest snapshot has identical sources. Returns the snapshot taken, if any.
    pub fn record(&self, path: &Path, cfg: &Config, reason: &str) -> Result<Option<SnapshotMeta>> {
        let (dir, files) = read_sources(path)?;
        let sibling = if dir || path.file_name().is_some_and(|n| n == LOCAL_FILE) {
            Sibling::Untracked
        } else {
            let local = path.with_file_name(LOCAL_FILE);
            if local.is_file() {
                Sibling::Present(std::fs::read_to_string(local)?)
            } else {
                Sibling::Absent
            }
        };
        let existing = self.list()?;
        if let Some(last) = existing.first()
            && let Ok(prev) = self.get(&last.id)
            && prev.dir == dir
            && prev.sibling == sibling
            && prev.files == files
        {
            return Ok(None);
        }
        let hash = crate::cluster::config_hash(cfg);
        let created_at = now();
        // Millisecond prefix keeps ids unique and ordered even for several reloads per second.
        let mut ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        if let Some(last) = existing.first() {
            ms = ms.max(id_millis(&last.id) + 1);
        }
        let id = format!("{ms}-{}", &hash[..hash.len().min(12)]);
        let snap = Snapshot {
            meta: SnapshotMeta {
                id: id.clone(),
                created_at,
                hash,
                reason: reason.into(),
            },
            dir,
            files,
            sibling,
        };
        create_dir_private(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        let tmp = self.dir.join(format!("{id}.tmp"));
        let bytes = serde_json::to_vec_pretty(&snap)?;
        let write_result = (|| -> Result<()> {
            use std::io::Write;
            let mut file =
                create_private_file(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
            file.write_all(&bytes)
                .with_context(|| format!("writing {}", tmp.display()))?;
            file.sync_all()
                .with_context(|| format!("syncing {}", tmp.display()))?;
            drop(file);
            std::fs::rename(&tmp, self.dir.join(format!("{id}.json")))
                .with_context(|| format!("renaming {} to snapshot", tmp.display()))?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        write_result?;
        // New snapshot is the newest 1 of `self.keep`; prune older entries from the already-read list.
        for old in existing.into_iter().skip(self.keep.saturating_sub(1)) {
            let _ = std::fs::remove_file(self.dir.join(format!("{}.json", old.id)));
        }
        Ok(Some(snap.meta))
    }

    /// Newest first.
    pub fn list(&self) -> Result<Vec<SnapshotMeta>> {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return Ok(vec![]);
        };
        let mut v = vec![];
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_none_or(|x| x != "json") {
                continue;
            }
            match std::fs::read(&p)
                .map_err(anyhow::Error::from)
                .and_then(|b| Ok(serde_json::from_slice::<SnapshotMeta>(&b)?))
            {
                Ok(m) => v.push(m),
                Err(e) => tracing::warn!("ignoring bad snapshot {}: {e:#}", p.display()),
            }
        }
        v.sort_by(|a, b| {
            id_millis(&b.id)
                .cmp(&id_millis(&a.id))
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(v)
    }

    pub fn get(&self, id: &str) -> Result<Snapshot> {
        anyhow::ensure!(
            !id.contains(['/', '\\']) && !id.starts_with('.'),
            "bad snapshot id {id:?}"
        );
        let p = self.dir.join(format!("{id}.json"));
        let b = std::fs::read(&p).with_context(|| format!("snapshot {id} not found"))?;
        Ok(serde_json::from_slice(&b)?)
    }

    /// Snapshot to roll back to: `id`, or the newest one whose hash differs from `current_hash`.
    pub fn target(&self, id: Option<&str>, current_hash: &str) -> Result<Snapshot> {
        if let Some(id) = id {
            return self.get(id);
        }
        let list = self.list()?;
        let m = list
            .iter()
            .find(|m| m.hash != current_hash)
            .context("no earlier snapshot with a different config")?;
        self.get(&m.id)
    }
}

/// Directory applies replace shared fragments. Only an explicit local.jsonc edit
/// (or a real snapshot rollback) may change the node's overlay.
pub fn preserve_local(files: &mut BTreeMap<String, String>, old: &BTreeMap<String, String>) {
    if let Some(local) = old.get(LOCAL_FILE) {
        files
            .entry(LOCAL_FILE.into())
            .or_insert_with(|| local.clone());
    }
}

impl Snapshot {
    /// Parse the snapshot's config without touching disk.
    pub fn config(&self) -> Result<Config> {
        let mut sources: Vec<(String, String)> = self
            .files
            .iter()
            .map(|(n, s)| (format!("snapshot {}/{n}", self.meta.id), s.clone()))
            .collect();
        if let Sibling::Present(text) = &self.sibling {
            sources.push((LOCAL_FILE.into(), text.clone()));
        }
        Config::from_sources(&sources)
    }

    /// Keep the prior files available until the caller completes runtime reload.
    pub fn restore(&self, path: &Path) -> Result<DiskBackup> {
        // Server::apply_config uses a synthetic snapshot, not a recorded rollback.
        if self.dir && self.meta.id == "apply" {
            let writer = WriteLock::acquire(path)?;
            let (_, old) = read_sources(path)?;
            let mut files = self.files.clone();
            preserve_local(&mut files, &old);
            warren_config::edit::validate(&files)?;
            return writer.replace(true, &files, &Sibling::Untracked, Some(&old));
        }
        self.config()
            .context("snapshot does not validate, refusing to restore")?;
        let writer = WriteLock::acquire(path)?;
        let backup = writer.replace(self.dir, &self.files, &self.sibling, None)?;
        // Legacy single-file snapshots have no overlay data. Preserve today's
        // sibling and refuse to claim success if the resulting config differs.
        if !self.dir && self.sibling == Sibling::Untracked && !self.meta.hash.is_empty() {
            match Config::load(path) {
                Ok(cfg) if crate::cluster::config_hash(&cfg) == self.meta.hash => (),
                _ => {
                    return Err(backup.revert(anyhow::anyhow!(
                        "cannot reproduce legacy snapshot with current local.jsonc"
                    )));
                }
            }
        }
        Ok(backup)
    }
}

fn create_dir_private(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn id_millis(id: &str) -> u128 {
    id.split('-')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Diff

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Answer {
    pub rcode: String,
    /// `TYPE rdata`, sorted, TTL-free.
    pub answers: Vec<String>,
    pub decided_by: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffEntry {
    pub name: String,
    pub qtype: String,
    pub client: IpAddr,
    pub count: u64,
    pub current: Answer,
    pub candidate: Answer,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub checked: usize,
    pub changed: usize,
    pub differences: Vec<DiffEntry>,
}

async fn answer(r: &Resolver, name: &str, qtype: RecordType, client: IpAddr) -> Answer {
    let mut req = Message::query();
    req.metadata.recursion_desired = true;
    let Ok(n) = Name::from_ascii(format!("{name}.")) else {
        return Answer {
            rcode: "BADNAME".into(),
            answers: vec![],
            decided_by: None,
        };
    };
    req.add_query(Query::query(n, qtype));
    let (out, trace) = r.handle(client, &req).await;
    let decided_by = trace
        .decided_by
        .and_then(|s| serde_json::to_value(s).ok())
        .and_then(|v| v.as_str().map(String::from));
    match out.into_message() {
        None => Answer {
            rcode: "DROPPED".into(),
            answers: vec![],
            decided_by,
        },
        Some(m) => {
            let mut answers: Vec<String> = m
                .answers
                .iter()
                .map(|r| format!("{} {}", r.record_type(), r.data))
                .collect();
            answers.sort();
            Answer {
                rcode: m.metadata.response_code.to_string(),
                answers,
                decided_by,
            }
        }
    }
}

/// Maximum number of concurrent config diff runs across HTTP and control socket callers.
const MAX_CONCURRENT_DIFFS: usize = 2;

static DIFF_SEMAPHORE: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_DIFFS);

/// Resolve the `limit` most-queried names through sandboxes of the current and
/// candidate config and report every name whose answer differs. Neither
/// sandbox writes the live cache, prefetches or counts queries; cache misses
/// go to upstream like any normal lookup.
pub async fn diff(live: &Resolver, candidate: &Config, limit: usize) -> Result<DiffReport> {
    let _permit = DIFF_SEMAPHORE.try_acquire().map_err(|_| {
        anyhow::anyhow!("too many concurrent config diffs (max {MAX_CONCURRENT_DIFFS})")
    })?;
    let current = live.sandbox(&live.config())?;
    let cand = live.sandbox(candidate)?;
    let top = live.top_names().top(limit);
    let checked = top.len();
    let mut differences: Vec<DiffEntry> = futures::stream::iter(top)
        .map(|e| {
            let (current, cand) = (current.clone(), cand.clone());
            async move {
                let qtype: RecordType = e.qtype.parse().unwrap_or(RecordType::A);
                let a = answer(&current, &e.name, qtype, e.client).await;
                let b = answer(&cand, &e.name, qtype, e.client).await;
                (a != b).then_some(DiffEntry {
                    name: e.name,
                    qtype: e.qtype,
                    client: e.client,
                    count: e.count,
                    current: a,
                    candidate: b,
                })
            }
        })
        .buffer_unordered(32)
        .filter_map(|x| async move { x })
        .collect()
        .await;
    differences.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    Ok(DiffReport {
        checked,
        changed: differences.len(),
        differences,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_n_orders_and_bounds() {
        let t = TopNames::with_capacity(2);
        let c: IpAddr = "127.0.0.1".parse().unwrap();
        for _ in 0..40 {
            t.record("a.com", RecordType::A, c);
        }
        for _ in 0..20 {
            t.record("b.com", RecordType::A, c);
        }
        for i in 0..10 {
            t.record(&format!("x{i}.com"), RecordType::A, c);
        }
        let top = t.top(2);
        assert_eq!(top[0].name, "a.com");
        assert_eq!(top[1].name, "b.com");
        assert!(t.len() <= 4);
    }

    #[test]
    fn legacy_snapshot_preserves_unknown_sibling_and_refuses_wrong_config() {
        let base =
            std::env::temp_dir().join(format!("warren-legacy-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("config.json");
        let local = base.join(LOCAL_FILE);
        let legacy: Snapshot = serde_json::from_value(serde_json::json!({
            "id":"1-old", "created_at":1, "reason":"start", "dir":false,
            "hash":crate::cluster::config_hash(&Config::from_sources(&[("config.json".into(), "{}".into())]).unwrap()),
            "files":{"config.json":"{}"}
        })).unwrap();
        let current = r#"{"cache":{"min_ttl":123}}"#;
        let overlay = r#"{"rewrites":[{"name":"app.test","answer":"10.0.0.9"}]}"#;
        std::fs::write(&path, current).unwrap();
        std::fs::write(&local, overlay).unwrap();
        assert!(legacy.restore(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), current);
        assert_eq!(std::fs::read_to_string(&local).unwrap(), overlay);
        std::fs::write(&local, "// keep\n{}").unwrap();
        legacy.restore(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "// keep\n{}");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn snapshot_roundtrip() {
        let base =
            std::env::temp_dir().join(format!("warren-snap-{}-{}", std::process::id(), now()));
        let cfgdir = base.join("cfg");
        std::fs::create_dir_all(&cfgdir).unwrap();
        let a = "// keep me\n{\"rewrites\": [{\"name\": \"a.test\", \"answer\": \"10.0.0.1\"},]}\n";
        std::fs::write(cfgdir.join("10-rw.jsonc"), a).unwrap();
        let store = SnapshotStore::new(&base.join("state"));
        let c1 = Config::load(&cfgdir).unwrap();
        let m1 = store.record(&cfgdir, &c1, "start").unwrap().unwrap();
        assert!(
            store.record(&cfgdir, &c1, "reload").unwrap().is_none(),
            "unchanged config is deduped"
        );

        std::fs::write(
            cfgdir.join("10-rw.jsonc"),
            a.replace("10.0.0.1", "10.0.0.2"),
        )
        .unwrap();
        std::fs::write(
            cfgdir.join("20-extra.json"),
            "{\"blocking\": {\"nxdomain_ttl\": 5}}\n",
        )
        .unwrap();
        let c2 = Config::load(&cfgdir).unwrap();
        let m2 = store.record(&cfgdir, &c2, "reload").unwrap().unwrap();
        assert_ne!(m1.hash, m2.hash);
        assert_eq!(store.list().unwrap().len(), 2);

        let t = store.target(None, &m2.hash).unwrap();
        assert_eq!(t.meta.id, m1.id);
        t.restore(&cfgdir).unwrap();
        assert_eq!(
            std::fs::read_to_string(cfgdir.join("10-rw.jsonc")).unwrap(),
            a
        );
        assert!(!cfgdir.join("20-extra.json").exists());
        assert_eq!(
            crate::cluster::config_hash(&Config::load(&cfgdir).unwrap()),
            m1.hash
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn restore_preserves_permissions_and_prunes_to_keep() {
        let base = std::env::temp_dir().join(format!(
            "warren-snap-perms-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let cfgdir = base.join("cfg");
        std::fs::create_dir_all(&cfgdir).unwrap();
        let f = cfgdir.join("10-rw.jsonc");
        std::fs::write(&f, "{\"cache\": {\"min_ttl\": 1}}\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut store = SnapshotStore::new(&base.join("state"));
        store.keep = 2;
        for ttl in [1u32, 2, 3] {
            std::fs::write(&f, format!("{{\"cache\": {{\"min_ttl\": {ttl}}}}}\n")).unwrap();
            let c = Config::load(&cfgdir).unwrap();
            store.record(&cfgdir, &c, "test").unwrap().unwrap();
        }
        let list = store.list().unwrap();
        assert_eq!(list.len(), 2, "pruned to keep=2");
        let older = store.get(&list[1].id).unwrap();
        // Remove the live file first to verify newly restored files default to mode 0o600.
        std::fs::remove_file(&f).unwrap();
        older.restore(&cfgdir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&store.dir).unwrap().permissions().mode() & 0o777,
                0o700,
                "snapshot dir must be mode 0o700"
            );
            let snap_file = store.dir.join(format!("{}.json", list[0].id));
            assert_eq!(
                std::fs::metadata(&snap_file).unwrap().permissions().mode() & 0o777,
                0o600,
                "snapshot file must be mode 0o600"
            );
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600,
                "newly restored config file must be mode 0o600"
            );
            // Pre-existing file permissions are preserved on subsequent restores.
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
            older.restore(&cfgdir).unwrap();
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o640,
                "pre-existing config file permissions must be preserved"
            );
        }
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn diff_rejects_when_concurrency_limit_is_reached() {
        let _p1 = DIFF_SEMAPHORE.acquire().await.unwrap();
        let _p2 = DIFF_SEMAPHORE.acquire().await.unwrap();
        let cfg = Config::default();
        let live = Resolver::new(&cfg).unwrap();
        let err = diff(&live, &cfg, 10).await.unwrap_err();
        assert!(
            err.to_string().contains("too many concurrent config diffs"),
            "unexpected error: {err:#}"
        );
    }
}
