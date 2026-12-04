//! Config snapshots (`snapshots`, `rollback`), the top-N queried-names counter
//! and the `diff` engine that compares answers between two configs.
//!
//! Snapshots live in `state_dir/snapshots/<id>.json`, where `id` is
//! `<unix_millis>-<hash>`. Each stores the raw source files (comments preserved)
//! so rollback restores exactly what was in git, plus the parsed-config hash.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use futures::StreamExt;
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::pipeline::Resolver;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Top-N counter

/// Bounded counter of recently queried `(name, qtype)` pairs. Keeps the last
/// client seen so `diff` can evaluate names in the right blocking group.
pub struct TopNames {
    cap: usize,
    inner: Mutex<HashMap<(String, RecordType), (u64, IpAddr)>>,
}

impl Default for TopNames {
    fn default() -> Self {
        Self::with_capacity(5000)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TopEntry {
    pub name: String,
    pub qtype: String,
    pub count: u64,
    pub client: IpAddr,
}

impl TopNames {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn record(&self, name: &str, qtype: RecordType, client: IpAddr) {
        if name.is_empty() {
            return;
        }
        let mut m = self.inner.lock().unwrap();
        let e = m.entry((name.to_string(), qtype)).or_insert((0, client));
        e.0 += 1;
        e.1 = client;
        if m.len() > self.cap * 2 {
            // Keep the top `cap` and halve their counts so old favourites decay.
            let mut v: Vec<_> = m.drain().collect();
            v.sort_by_key(|e| std::cmp::Reverse(e.1.0));
            v.truncate(self.cap);
            m.extend(v.into_iter().map(|(k, (c, ip))| (k, (c.div_ceil(2), ip))));
        }
    }

    /// Most queried first (ties by name for stable output).
    pub fn top(&self, n: usize) -> Vec<TopEntry> {
        let m = self.inner.lock().unwrap();
        let mut v: Vec<_> = m
            .iter()
            .map(|((name, t), (c, ip))| TopEntry {
                name: name.clone(),
                qtype: t.to_string(),
                count: *c,
                client: *ip,
            })
            .collect();
        v.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.qtype.cmp(&b.qtype))
        });
        v.truncate(n);
        v
    }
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
}

pub struct SnapshotStore {
    dir: PathBuf,
    /// Max snapshots kept (oldest pruned).
    keep: usize,
}

/// Raw `*.jsonc` / `*.json` sources for a config path.
pub fn read_sources(path: &Path) -> Result<(bool, BTreeMap<String, String>)> {
    let mut files = BTreeMap::new();
    if path.is_dir() {
        for e in std::fs::read_dir(path)? {
            let p = e?.path();
            if crate::config::is_config_file(&p) {
                let n = p.file_name().unwrap().to_string_lossy().into_owned();
                files.insert(n, std::fs::read_to_string(&p)?);
            }
        }
        Ok((true, files))
    } else {
        let n = path
            .file_name()
            .context("config path has no file name")?
            .to_string_lossy()
            .into_owned();
        files.insert(
            n,
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
        );
        Ok((false, files))
    }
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
        if let Some(last) = self.list()?.first()
            && let Ok(prev) = self.get(&last.id)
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
        if let Some(last) = self.list()?.first() {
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
        };
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        let tmp = self.dir.join(format!("{id}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec_pretty(&snap)?)?;
        std::fs::rename(&tmp, self.dir.join(format!("{id}.json")))?;
        self.prune()?;
        Ok(Some(snap.meta))
    }

    fn prune(&self) -> Result<()> {
        for old in self.list()?.into_iter().skip(self.keep) {
            let _ = std::fs::remove_file(self.dir.join(format!("{}.json", old.id)));
        }
        Ok(())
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

impl Snapshot {
    /// Parse the snapshot's config without touching disk.
    pub fn config(&self) -> Result<Config> {
        let sources: Vec<(String, String)> = self
            .files
            .iter()
            .map(|(n, s)| (format!("snapshot {}/{n}", self.meta.id), s.clone()))
            .collect();
        Config::from_sources(&sources)
    }

    /// Write this snapshot's sources back to `path` (a file or directory).
    /// In directory mode, config files absent from the snapshot are removed.
    pub fn restore(&self, path: &Path) -> Result<()> {
        self.config()
            .context("snapshot does not validate, refusing to restore")?;
        if self.dir {
            if !path.is_dir() {
                bail!(
                    "snapshot is of a config directory but {} is not a directory",
                    path.display()
                );
            }
            for e in std::fs::read_dir(path)? {
                let p = e?.path();
                let n = p.file_name().unwrap().to_string_lossy().into_owned();
                if crate::config::is_config_file(&p) && !self.files.contains_key(&n) {
                    std::fs::remove_file(&p)?;
                }
            }
            for (n, s) in &self.files {
                write_atomic(&path.join(n), s)?;
            }
        } else {
            let s = self.files.values().next().context("empty snapshot")?;
            write_atomic(path, s)?;
        }
        Ok(())
    }
}

fn id_millis(id: &str) -> u128 {
    id.split('-')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn write_atomic(p: &Path, s: &str) -> Result<()> {
    let mut tmp = p.as_os_str().to_owned();
    tmp.push(".warren-tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, s).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, p).with_context(|| format!("renaming to {}", p.display()))?;
    Ok(())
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

/// Resolve the `limit` most-queried names through sandboxes of the current and
/// candidate config and report every name whose answer differs. Neither
/// sandbox writes the live cache, prefetches or counts queries; cache misses
/// go to upstream like any normal lookup.
pub async fn diff(live: &Resolver, candidate: &Config, limit: usize) -> Result<DiffReport> {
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
        assert!(t.inner.lock().unwrap().len() <= 4);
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
}
