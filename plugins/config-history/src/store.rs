//! Pure logic (no WIT imports): version records, revision parsing, semantic diff.
//! Storage goes through the [`Kv`] trait so it is unit-testable on the host.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub trait Kv {
    fn get(&self, k: &str) -> Option<String>;
    fn set(&mut self, k: &str, v: &str) -> Result<(), String>;
    fn delete(&mut self, k: &str) -> Result<(), String>;
    fn keys(&self, prefix: &str) -> Vec<String>;
}

/// One stored config version.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Version {
    /// Monotonic revision number (1, 2, ...).
    pub rev: u64,
    /// Short content id of `files` (16 hex chars).
    pub id: String,
    pub time_ms: u64,
    /// What caused the change: `start`, `reload`, `rollback to 7`, `import`, ...
    pub source: String,
    /// warren's `config_hash` (cluster-comparable).
    pub hash: String,
    /// Config path was a directory of fragments.
    pub dir: bool,
    /// Raw source files, comments preserved.
    pub files: BTreeMap<String, String>,
    /// Parsed config as JSON (defaults filled), used for semantic diffs.
    pub config: Value,
}

/// Listing entry (no file bodies).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Entry {
    pub rev: u64,
    pub id: String,
    pub time_ms: u64,
    pub source: String,
    pub hash: String,
}

impl From<&Version> for Entry {
    fn from(v: &Version) -> Self {
        Entry { rev: v.rev, id: v.id.clone(), time_ms: v.time_ms, source: v.source.clone(), hash: v.hash.clone() }
    }
}

/// `config-reloaded` event detail as emitted by the host.
#[derive(Debug, Deserialize)]
pub struct Changed {
    pub source: String,
    pub hash: String,
    #[serde(default)]
    pub dir: bool,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub config: Value,
}

pub fn content_id(files: &BTreeMap<String, String>, dir: bool) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |b: &[u8]| {
        for x in b {
            h ^= *x as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    eat(&[dir as u8]);
    for (n, t) in files {
        eat(n.as_bytes());
        eat(&[0]);
        eat(t.as_bytes());
        eat(&[0]);
    }
    format!("{h:016x}")
}

fn key(rev: u64) -> String {
    format!("v/{rev:010}")
}

pub struct Store<'a, K: Kv> {
    pub kv: &'a mut K,
    /// Max versions kept (oldest pruned). 0 = unlimited.
    pub keep: usize,
}

impl<K: Kv> Store<'_, K> {
    pub fn head_rev(&self) -> u64 {
        self.kv.get("head").and_then(|s| s.parse().ok()).unwrap_or(0)
    }

    pub fn get(&self, rev: u64) -> Option<Version> {
        serde_json::from_str(&self.kv.get(&key(rev))?).ok()
    }

    /// Record a change. Returns the new version, or `None` if the sources equal HEAD's.
    pub fn record(&mut self, c: Changed, time_ms: u64) -> Result<Option<Version>, String> {
        if c.files.is_empty() {
            return Err("event has no config files (server started without a config path?)".into());
        }
        let id = content_id(&c.files, c.dir);
        let head = self.head_rev();
        if self.get(head).is_some_and(|h| h.id == id) {
            return Ok(None);
        }
        let v = Version { rev: head + 1, id, time_ms, source: c.source, hash: c.hash, dir: c.dir, files: c.files, config: c.config };
        self.kv.set(&key(v.rev), &serde_json::to_string(&v).map_err(|e| e.to_string())?)?;
        self.kv.set("head", &v.rev.to_string())?;
        if self.keep > 0 && v.rev as usize > self.keep {
            let cutoff = key(v.rev - self.keep as u64);
            for k in self.kv.keys("v/").into_iter().filter(|k| *k <= cutoff) {
                self.kv.delete(&k)?;
            }
        }
        Ok(Some(v))
    }

    /// Newest first.
    pub fn log(&self, n: usize) -> Vec<Entry> {
        let mut keys = self.kv.keys("v/");
        keys.reverse();
        keys.iter().take(n).filter_map(|k| serde_json::from_str::<Version>(&self.kv.get(k)?).ok()).map(|v| Entry::from(&v)).collect()
    }

    /// `HEAD`, `HEAD~N`, `~N`, a revision number, `@<rev>`, or a content-id / config-hash prefix
    /// (at least 4 hex chars; newest match wins).
    pub fn resolve(&self, rev: &str) -> Result<Version, String> {
        let head = self.head_rev();
        let rev = rev.trim();
        let back = |n: &str| -> Result<u64, String> {
            let n: u64 = if n.is_empty() { 1 } else { n.parse().map_err(|_| format!("bad revision {rev:?}"))? };
            head.checked_sub(n).filter(|r| *r > 0).ok_or_else(|| format!("{rev}: only {head} revision(s) recorded"))
        };
        let r = if rev.eq_ignore_ascii_case("head") || rev.is_empty() {
            head
        } else if let Some(n) = rev.strip_prefix("HEAD~").or_else(|| rev.strip_prefix("head~")).or_else(|| rev.strip_prefix('~')) {
            back(n)?
        } else if let Some(n) = rev.strip_prefix('@').filter(|n| n.parse::<u64>().is_ok()).or_else(|| (rev.len() < 8 && rev.parse::<u64>().is_ok()).then_some(rev)) {
            n.parse().unwrap()
        } else if rev.len() >= 4 && rev.chars().all(|c| c.is_ascii_hexdigit()) {
            let rev = rev.to_ascii_lowercase();
            let mut keys = self.kv.keys("v/");
            keys.reverse();
            return keys
                .iter()
                .filter_map(|k| serde_json::from_str::<Version>(&self.kv.get(k)?).ok())
                .find(|v| v.id.starts_with(&rev) || v.hash.starts_with(&rev))
                .ok_or_else(|| format!("no revision matching {rev:?}"));
        } else {
            return Err(format!("bad revision {rev:?} (use HEAD, HEAD~N, a number, or an id prefix)"));
        };
        self.get(r).ok_or_else(|| format!("revision {r} not found (pruned or never recorded)"))
    }
}

// ---------------------------------------------------------------------------
// Semantic diff

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Change {
    /// e.g. `rewrites[name=x.lan].answer`, `blocking.groups[name=kids]`, `upstream.servers[+]`.
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<Value>,
}

/// Arrays whose items are all objects with a unique string `name` are matched by name.
fn keyed(a: &[Value]) -> Option<BTreeMap<String, &Value>> {
    let m: BTreeMap<String, &Value> = a.iter().filter_map(|v| Some((v.get("name")?.as_str()?.to_string(), v))).collect();
    (m.len() == a.len()).then_some(m)
}

fn walk(path: &str, a: Option<&Value>, b: Option<&Value>, out: &mut Vec<Change>) {
    let join = |k: &str| if path.is_empty() { k.to_string() } else { format!("{path}.{k}") };
    match (a, b) {
        (Some(Value::Object(x)), Some(Value::Object(y))) => {
            for k in x.keys().chain(y.keys()).collect::<BTreeSet<_>>() {
                walk(&join(k), x.get(k), y.get(k), out);
            }
        }
        (Some(Value::Array(x)), Some(Value::Array(y))) if x != y => match (keyed(x), keyed(y)) {
            (Some(mx), Some(my)) if !mx.is_empty() || !my.is_empty() => {
                for k in mx.keys().chain(my.keys()).collect::<BTreeSet<_>>() {
                    walk(&format!("{path}[name={k}]"), mx.get(k).copied(), my.get(k).copied(), out);
                }
            }
            _ => {
                let before = out.len();
                for v in x.iter().filter(|v| !y.contains(v)) {
                    out.push(Change { path: format!("{path}[-]"), old: Some(v.clone()), new: None });
                }
                for v in y.iter().filter(|v| !x.contains(v)) {
                    out.push(Change { path: format!("{path}[+]"), old: None, new: Some(v.clone()) });
                }
                if out.len() == before {
                    out.push(Change { path: format!("{path}[order]"), old: Some(Value::Array(x.clone())), new: Some(Value::Array(y.clone())) });
                }
            }
        },
        (x, y) if x != y => out.push(Change { path: path.to_string(), old: x.cloned(), new: y.cloned() }),
        _ => {}
    }
}

pub fn semantic_diff(a: &Value, b: &Value) -> Vec<Change> {
    let mut out = vec![];
    walk("", Some(a), Some(b), &mut out);
    out
}

/// Line diff of raw sources (`-`/`+` lines per file, LCS-based, small files only).
pub fn text_diff(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> String {
    let mut o = String::new();
    for n in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        let (x, y) = (a.get(n).map(String::as_str).unwrap_or(""), b.get(n).map(String::as_str).unwrap_or(""));
        if x == y {
            continue;
        }
        o += &format!("--- a/{n}\n+++ b/{n}\n");
        let (xl, yl): (Vec<&str>, Vec<&str>) = (x.lines().collect(), y.lines().collect());
        if xl.len() * yl.len() > 4_000_000 {
            o += "(too large for a line diff)\n";
            continue;
        }
        // LCS table.
        let mut t = vec![vec![0u32; yl.len() + 1]; xl.len() + 1];
        for i in (0..xl.len()).rev() {
            for j in (0..yl.len()).rev() {
                t[i][j] = if xl[i] == yl[j] { t[i + 1][j + 1] + 1 } else { t[i + 1][j].max(t[i][j + 1]) };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < xl.len() || j < yl.len() {
            if i < xl.len() && j < yl.len() && xl[i] == yl[j] {
                i += 1;
                j += 1;
            } else if i < xl.len() && (j == yl.len() || t[i + 1][j] >= t[i][j + 1]) {
                o += &format!("-{}\n", xl[i]);
                i += 1;
            } else {
                o += &format!("+{}\n", yl[j]);
                j += 1;
            }
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Default)]
    struct Mem(BTreeMap<String, String>);
    impl Kv for Mem {
        fn get(&self, k: &str) -> Option<String> {
            self.0.get(k).cloned()
        }
        fn set(&mut self, k: &str, v: &str) -> Result<(), String> {
            self.0.insert(k.into(), v.into());
            Ok(())
        }
        fn delete(&mut self, k: &str) -> Result<(), String> {
            self.0.remove(k);
            Ok(())
        }
        fn keys(&self, p: &str) -> Vec<String> {
            self.0.keys().filter(|k| k.starts_with(p)).cloned().collect()
        }
    }

    fn ch(src: &str, text: &str, cfg: Value) -> Changed {
        Changed { source: src.into(), hash: format!("{:016x}", text.len()), dir: false, files: BTreeMap::from([("w.jsonc".into(), text.into())]), config: cfg }
    }

    #[test]
    fn records_dedupes_resolves_and_prunes() {
        let mut kv = Mem::default();
        let mut s = Store { kv: &mut kv, keep: 3 };
        assert!(s.resolve("HEAD").is_err());
        let v1 = s.record(ch("start", "{}", json!({})), 1).unwrap().unwrap();
        assert_eq!(v1.rev, 1);
        assert!(s.record(ch("reload", "{}", json!({})), 2).unwrap().is_none(), "identical sources skipped");
        for (i, t) in ["{ }", "{  }", "{   }"].iter().enumerate() {
            s.record(ch("reload", t, json!({})), 3 + i as u64).unwrap().unwrap();
        }
        assert_eq!(s.head_rev(), 4);
        let log = s.log(10);
        assert_eq!(log.iter().map(|e| e.rev).collect::<Vec<_>>(), vec![4, 3, 2], "rev 1 pruned (keep 3)");
        assert_eq!(s.resolve("HEAD").unwrap().rev, 4);
        assert_eq!(s.resolve("HEAD~2").unwrap().rev, 2);
        assert_eq!(s.resolve("~1").unwrap().rev, 3);
        assert_eq!(s.resolve("3").unwrap().rev, 3);
        assert!(s.resolve("1").unwrap_err().contains("pruned"));
        assert!(s.resolve("HEAD~9").is_err());
        let id = s.get(3).unwrap().id;
        assert_eq!(s.resolve(&id[..6]).unwrap().rev, 3);
        assert!(s.resolve("zz!").is_err());
        assert!(s.record(Changed { files: BTreeMap::new(), ..ch("x", "", json!({})) }, 9).is_err());
    }

    #[test]
    fn semantic_diff_by_name_and_sets() {
        let a = json!({"rewrites": [{"name": "a.lan", "answer": "1.1.1.1"}, {"name": "b.lan", "answer": "2.2.2.2"}], "upstream": {"servers": ["x", "y"]}});
        let b = json!({"rewrites": [{"name": "b.lan", "answer": "2.2.2.3"}, {"name": "c.lan", "answer": "3.3.3.3"}], "upstream": {"servers": ["y", "z"]}});
        let d = semantic_diff(&a, &b);
        let p: Vec<&str> = d.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(p, vec!["rewrites[name=a.lan]", "rewrites[name=b.lan].answer", "rewrites[name=c.lan]", "upstream.servers[-]", "upstream.servers[+]"]);
        assert_eq!(d[1].old, Some(json!("2.2.2.2")));
        assert!(semantic_diff(&a, &a).is_empty());
        let r = semantic_diff(&json!({"l": [1, 2]}), &json!({"l": [2, 1]}));
        assert_eq!(r[0].path, "l[order]");
    }

    #[test]
    fn text_diff_lines() {
        let a = BTreeMap::from([("w.jsonc".to_string(), "a\nb\nc\n".to_string())]);
        let b = BTreeMap::from([("w.jsonc".to_string(), "a\nB\nc\nd\n".to_string())]);
        assert_eq!(text_diff(&a, &b), "--- a/w.jsonc\n+++ b/w.jsonc\n-b\n+B\n+d\n");
        assert_eq!(text_diff(&a, &a), "");
    }
}
