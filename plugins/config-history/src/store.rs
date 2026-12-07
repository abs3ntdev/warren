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

    fn set_with_evict(&mut self, existing: &mut Vec<String>, k: &str, val: &str) -> Result<(), String> {
        loop {
            match self.kv.set(k, val) {
                Ok(()) => return Ok(()),
                Err(e) if e.contains("16 MiB") || e.contains("exceeds") => {
                    if existing.is_empty() {
                        return Err(e);
                    }
                    let oldest = existing.remove(0);
                    self.kv.delete(&oldest)?;
                }
                Err(e) => return Err(e),
            }
        }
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
        let encoded = serde_json::to_string(&v).map_err(|e| e.to_string())?;
        // Prune BEFORE writing the new revision so hitting the host's 16 MiB KV cap cannot
        // permanently wedge history recording.
        let mut existing = self.kv.keys("v/");
        existing.sort();
        if self.keep > 0 && existing.len() >= self.keep {
            let drop_n = existing.len() - (self.keep - 1);
            for k in existing.drain(..drop_n) {
                self.kv.delete(&k)?;
            }
        }
        self.set_with_evict(&mut existing, &key(v.rev), &encoded)?;
        self.set_with_evict(&mut existing, "head", &v.rev.to_string())?;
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

/// Redact inline string values for sensitive config keys (e.g. `password_hash`, inline `secret` /
/// `token` / `password` / `api_key`) before pushing config files off-box to GitHub.
/// Preserves JSONC comments, formatting, and `{ "file": ... }` / `{ "env": ... }` secret references.
pub fn redact_jsonc(input: &str) -> String {
    fn is_sensitive_key(k: &str) -> bool {
        matches!(
            k.to_ascii_lowercase().as_str(),
            "password_hash"
                | "password"
                | "secret"
                | "client_secret"
                | "session_secret"
                | "api_key"
                | "token"
                | "bearer_token"
                | "private_key"
                | "access_token"
                | "refresh_token"
                | "webhook_secret"
        )
    }

    fn scan_string(b: &[u8], start: usize) -> Option<usize> {
        let mut i = start + 1;
        while i < b.len() {
            match b[i] {
                b'\\' => i += 2,
                b'"' => return Some(i + 1),
                _ => i += 1,
            }
        }
        None
    }

    fn skip_ws_and_comments(b: &[u8], mut i: usize) -> usize {
        while i < b.len() {
            if b[i].is_ascii_whitespace() {
                i += 1;
            } else if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
                i += 2;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            } else if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
            } else {
                break;
            }
        }
        i
    }

    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last_copied = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'/' && (b[i + 1] == b'/' || b[i + 1] == b'*') {
            i = skip_ws_and_comments(b, i);
            continue;
        }
        if b[i] == b'"' {
            let Some(end) = scan_string(b, i) else { break };
            let after_key = skip_ws_and_comments(b, end);
            if after_key < b.len() && b[after_key] == b':' {
                let val_start = skip_ws_and_comments(b, after_key + 1);
                if val_start < b.len() && b[val_start] == b'"' {
                    let Some(val_end) = scan_string(b, val_start) else { break };
                    if let Ok(key) = serde_json::from_str::<String>(&input[i..end])
                        && is_sensitive_key(&key)
                        && let Ok(val) = serde_json::from_str::<String>(&input[val_start..val_end])
                        && !val.is_empty()
                        && val != "<REDACTED>"
                    {
                        out.push_str(&input[last_copied..val_start]);
                        out.push_str("\"<REDACTED>\"");
                        last_copied = val_end;
                    }
                    i = val_end;
                } else {
                    i = val_start;
                }
            } else {
                i = end;
            }
            continue;
        }
        i += 1;
    }
    out.push_str(&input[last_copied..]);
    out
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

    #[test]
    fn prunes_before_writing_and_evicts_on_kv_cap() {
        struct CappedMem {
            map: BTreeMap<String, String>,
            max_bytes: usize,
        }
        impl Kv for CappedMem {
            fn get(&self, k: &str) -> Option<String> {
                self.map.get(k).cloned()
            }
            fn set(&mut self, k: &str, v: &str) -> Result<(), String> {
                let mut next = self.map.clone();
                next.insert(k.into(), v.into());
                let size = serde_json::to_vec(&next).unwrap().len();
                if size > self.max_bytes {
                    return Err("kv store exceeds 16 MiB".into());
                }
                self.map = next;
                Ok(())
            }
            fn delete(&mut self, k: &str) -> Result<(), String> {
                self.map.remove(k);
                Ok(())
            }
            fn keys(&self, p: &str) -> Vec<String> {
                self.map.keys().filter(|k| k.starts_with(p)).cloned().collect()
            }
        }

        // Size budget fits ~2 revisions: keep=10 would wedge if eviction didn't happen on cap,
        // and keep=2 would wedge if pruning happened after set.
        let mut kv = CappedMem { map: BTreeMap::new(), max_bytes: 650 };
        let mut s = Store { kv: &mut kv, keep: 2 };
        for i in 0..5u64 {
            let body = format!("{{\"v\": {i}, \"pad\": \"{}\"}}", "x".repeat(60));
            s.record(ch("reload", &body, json!({})), i + 1).unwrap().unwrap();
        }
        assert_eq!(s.head_rev(), 5);
        assert_eq!(s.log(10).iter().map(|e| e.rev).collect::<Vec<_>>(), vec![5, 4]);

        // Even with keep=0 (unlimited), size-cap eviction prevents wedging.
        let mut kv = CappedMem { map: BTreeMap::new(), max_bytes: 650 };
        let mut s = Store { kv: &mut kv, keep: 0 };
        for i in 0..5u64 {
            let body = format!("{{\"v\": {i}, \"pad\": \"{}\"}}", "y".repeat(60));
            s.record(ch("reload", &body, json!({})), i + 1).unwrap().unwrap();
        }
        assert_eq!(s.head_rev(), 5);
        assert!(s.get(5).is_some());
    }

    #[test]
    fn redacts_sensitive_jsonc_fields_preserving_comments_and_refs() {
        let src = r#"// "password": "comment-stays"
{
  "api": {
    "tokens": [{ "name": "root", "secret": { "file": "admin.token" } }],
    "users": [{ "name": "admin", "password_hash": "$argon2id$v=19$m=19456$abc" }],
    "session_secret": "raw-inline-secret\"escaped"
  },
  "plugins": [{
    "config": { "api_key_secret": "unifi_key", "token": "tok-123" }
  }]
}
"#;
        let out = redact_jsonc(src);
        assert!(out.contains(r#"// "password": "comment-stays""#), "{out}");
        assert!(out.contains(r#""secret": { "file": "admin.token" }"#), "{out}");
        assert!(out.contains(r#""password_hash": "<REDACTED>""#), "{out}");
        assert!(!out.contains("$argon2id$"), "{out}");
        assert!(out.contains(r#""session_secret": "<REDACTED>""#), "{out}");
        assert!(!out.contains("raw-inline-secret"), "{out}");
        assert!(out.contains(r#""api_key_secret": "unifi_key""#), "{out}");
        assert!(out.contains(r#""token": "<REDACTED>""#), "{out}");
        assert!(!out.contains("tok-123"), "{out}");
    }
}
