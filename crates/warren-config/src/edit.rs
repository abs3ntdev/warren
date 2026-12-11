//! Comment-preserving edits of the on-disk JSONC config.
//!
//! The API edits whole sections (`blocking.groups`, `blocking.lists`, `rewrites`,
//! `blocking.groups[name=x].allow`) through `jsonc_parser`'s CST, so comments and formatting
//! elsewhere in the file survive. Directory configs: the fragment that already defines the
//! section is edited; a section defined in several fragments is refused (edit by hand).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use jsonc_parser::cst::{CstInputValue, CstObject, CstRootNode};
use serde_json::Value;

use super::{CONFIG_EXTENSIONS, Config, is_config_file};

fn random_hex(n: usize) -> String {
    let mut raw = vec![0u8; n];
    getrandom::fill(&mut raw).expect("OS RNG");
    hex::encode(raw)
}

pub fn parse_options() -> jsonc_parser::ParseOptions {
    jsonc_parser::ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        ..strict()
    }
}

fn strict() -> jsonc_parser::ParseOptions {
    jsonc_parser::ParseOptions {
        allow_comments: false,
        allow_trailing_commas: false,
        allow_loose_object_property_names: false,
        allow_missing_commas: false,
        allow_single_quoted_strings: false,
        allow_hexadecimal_numbers: false,
        allow_unary_plus_numbers: false,
        allow_bare_decimal_point_numbers: false,
        allow_non_finite_numbers: false,
        allow_extended_string_escapes: false,
    }
}

pub fn to_input(v: &Value) -> CstInputValue {
    match v {
        Value::Null => CstInputValue::Null,
        Value::Bool(b) => CstInputValue::Bool(*b),
        Value::Number(n) => CstInputValue::Number(n.to_string()),
        Value::String(s) => CstInputValue::String(s.clone()),
        Value::Array(a) => CstInputValue::Array(a.iter().map(to_input).collect()),
        Value::Object(o) => {
            CstInputValue::Object(o.iter().map(|(k, v)| (k.clone(), to_input(v))).collect())
        }
    }
}

/// Raw config sources: `(is_dir, file name -> text)`.
pub fn read_sources(path: &Path) -> Result<(bool, BTreeMap<String, String>)> {
    let mut files = BTreeMap::new();
    if path.is_dir() {
        for e in std::fs::read_dir(path)? {
            let p = e?.path();
            if is_config_file(&p) {
                files.insert(
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read_to_string(&p)?,
                );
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

/// Parse `files` as a config (validation included).
pub fn validate(files: &BTreeMap<String, String>) -> Result<Config> {
    let s: Vec<(String, String)> = files.iter().map(|(n, t)| (n.clone(), t.clone())).collect();
    Config::from_sources(&s)
}

pub fn check_name(n: &str) -> Result<()> {
    if n.is_empty()
        || n.contains(['/', '\\'])
        || n.starts_with('.')
        || !CONFIG_EXTENSIONS
            .iter()
            .any(|e| n.ends_with(&format!(".{e}")))
    {
        bail!("bad config file name {n:?}");
    }
    Ok(())
}

/// Stage `content` into a unique temp file next to `dest`, preserving `dest`'s permissions when
/// it already exists (or creating newly created files with Unix mode `0o600`), and `sync_all()`
/// before returning the temp path.
fn stage_file(dest: &Path, content: &str) -> Result<PathBuf> {
    let existing_perms = std::fs::metadata(dest).ok().map(|m| m.permissions());
    let mut tmp_os = dest.as_os_str().to_owned();
    tmp_os.push(format!(".warren-tmp-{}", random_hex(8)));
    let tmp = PathBuf::from(tmp_os);
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mode = existing_perms.as_ref().map_or(0o600, |p| p.mode());
            opts.mode(mode);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(content.as_bytes())?;
        if let Some(perms) = existing_perms {
            f.set_permissions(perms)?;
        }
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing {}", tmp.display()));
    }
    Ok(tmp)
}

/// Replace the shared sources only. A sibling local.jsonc is never part of a peer write.
pub fn write_sources(path: &Path, dir: bool, files: &BTreeMap<String, String>) -> Result<()> {
    WriteLock::acquire(path)?.replace(dir, files, &Sibling::Untracked, None)?;
    Ok(())
}

/// Only local single-file snapshots manage a sibling overlay. Legacy snapshots
/// and ordinary edits do not know its prior state and must leave it alone.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Sibling {
    #[default]
    Untracked,
    Absent,
    Present(String),
}

/// Lock the containing directory, whose inode survives file replacement. Never
/// block a runtime worker waiting for another process to release the lock.
pub struct WriteLock<'a> {
    path: &'a Path,
    _lock: fs::File,
}

impl<'a> WriteLock<'a> {
    pub fn acquire(path: &'a Path) -> Result<Self> {
        let parent = if path.is_dir() {
            path
        } else {
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
        };
        let lock = fs::File::open(parent)?;
        lock.try_lock()
            .context("cannot lock config for writing; retry the edit")?;
        Ok(Self { path, _lock: lock })
    }

    /// Stage changes before touching live files. When editing an existing set,
    /// skip unchanged fragments and check the read set again just before commit.
    pub fn replace(
        self,
        dir: bool,
        files: &BTreeMap<String, String>,
        sibling: &Sibling,
        expected: Option<&BTreeMap<String, String>>,
    ) -> Result<DiskBackup> {
        let path = self.path;
        anyhow::ensure!(
            dir == path.is_dir(),
            "config layout changed at {}",
            path.display()
        );
        anyhow::ensure!(
            dir || files.len() == 1,
            "single-file config takes exactly one file"
        );
        let mut staged = Vec::new();
        for (name, text) in files {
            check_name(name)?;
            if expected.and_then(|old| old.get(name)) == Some(text) {
                continue;
            }
            let dest = if dir {
                path.join(name)
            } else {
                path.to_owned()
            };
            staged.push((Some(Temp(stage_file(&dest, text)?)), dest));
        }
        if dir {
            for entry in fs::read_dir(path)? {
                let p = entry?.path();
                if is_config_file(&p)
                    && !files.contains_key(&*p.file_name().unwrap().to_string_lossy())
                {
                    staged.push((None, p));
                }
            }
        } else if !matches!(sibling, Sibling::Untracked) {
            let local = path.with_file_name(super::LOCAL_FILE);
            anyhow::ensure!(
                path != local,
                "cannot restore a sibling over the main config"
            );
            if let Sibling::Present(text) = sibling {
                staged.push((Some(Temp(stage_file(&local, text)?)), local));
            } else if local.is_file() {
                staged.push((None, local));
            }
        }
        if let Some(old) = expected {
            let (current_dir, current) = read_sources(path)?;
            anyhow::ensure!(
                dir == current_dir && *old == current,
                "config changed during edit; retry"
            );
        }
        let mut backup = DiskBackup {
            originals: Vec::new(),
            _lock: self._lock,
        };
        for (tmp, dest) in staged {
            if let Err(err) = backup
                .install(tmp, &dest)
                .with_context(|| format!("updating {}", dest.display()))
            {
                return Err(backup.revert(err));
            }
        }
        Ok(backup)
    }
}

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

// Protected hard links can deny linking a readable file owned by another user.
#[cfg(unix)]
fn copy_backup(dest: &Path, prior: PathBuf) -> Result<Temp> {
    use std::os::unix::fs::OpenOptionsExt;

    // The path could have changed since symlink_metadata. Don't follow a link
    // or block on a FIFO, and check the opened file before copying any bytes.
    let mut src = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dest)?;
    anyhow::ensure!(src.metadata()?.is_file(), "not a regular config file");
    let mut out = fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&prior)?;
    let backup = Temp(prior);
    std::io::copy(&mut src, &mut out)?;
    out.sync_all()?;
    Ok(backup)
}

/// Undo only successful operations, in reverse order. Prefer same-directory
/// links to preserve mode and ownership; copied backups stay private.
/// Drop after a successful reload to discard the backups.
pub struct DiskBackup {
    originals: Vec<(PathBuf, Option<Temp>)>,
    _lock: fs::File,
}

impl DiskBackup {
    fn install(&mut self, tmp: Option<Temp>, dest: &Path) -> Result<()> {
        let prior = dest.with_file_name(format!(".warren-old-{}", random_hex(12)));
        let old = match fs::hard_link(dest, &prior) {
            Ok(()) => Some(Temp(prior)),
            Err(e) => match fs::symlink_metadata(dest) {
                #[cfg(unix)]
                Ok(m) if m.is_file() => Some(copy_backup(dest, prior)?),
                Err(missing) if missing.kind() == std::io::ErrorKind::NotFound && tmp.is_some() => {
                    None
                }
                _ => return Err(e.into()),
            },
        };
        match tmp {
            Some(t) => fs::rename(&t.0, dest)?,
            None => fs::remove_file(dest)?,
        }
        self.originals.push((dest.to_owned(), old));
        Ok(())
    }

    pub fn revert(self, cause: anyhow::Error) -> anyhow::Error {
        let mut errors = vec![];
        for (dest, old) in self.originals.into_iter().rev() {
            let result = match old {
                Some(mut t) => fs::rename(&t.0, &dest).map_err(|e| {
                    let saved = std::mem::take(&mut t.0);
                    format!("{e} (original saved at {})", saved.display())
                }),
                None => fs::remove_file(&dest).map_err(|e| e.to_string()),
            };
            if let Err(err) = result {
                errors.push(format!("{}: {err}", dest.display()));
            }
        }
        if errors.is_empty() {
            cause
        } else {
            anyhow::anyhow!(
                "{cause:#}; additionally failed to restore previous config on disk: {}",
                errors.join("; ")
            )
        }
    }
}

/// Navigate `path` (object keys) from the root object, optionally creating objects.
fn object_at(root: &CstRootNode, path: &[&str], create: bool) -> Option<CstObject> {
    let mut o = if create {
        root.object_value_or_set()
    } else {
        root.object_value()?
    };
    for k in path {
        o = if create {
            o.object_value_or_set(k)
        } else {
            o.object_value(k)?
        };
    }
    Some(o)
}

fn has_key(text: &str, parent: &[&str], key: &str) -> bool {
    CstRootNode::parse(text, &parse_options())
        .ok()
        .and_then(|r| object_at(&r, parent, false))
        .is_some_and(|o| o.get(key).is_some())
}

/// Set `parent.key = value` in the right source file and return the new file set.
/// Fragment choice: the one file defining `parent.key`; else the first file (sorted) that
/// defines `parent`; else the first file.
pub fn set_section(
    files: &BTreeMap<String, String>,
    parent: &[&str],
    key: &str,
    value: &Value,
) -> Result<BTreeMap<String, String>> {
    let defining: Vec<&String> = files
        .iter()
        .filter(|(_, t)| has_key(t, parent, key))
        .map(|(n, _)| n)
        .collect();
    let target = match defining.as_slice() {
        [one] => (*one).clone(),
        [] => files
            .iter()
            .find(|(_, t)| {
                parent.is_empty()
                    || CstRootNode::parse(t, &parse_options())
                        .ok()
                        .and_then(|r| object_at(&r, parent, false))
                        .is_some()
            })
            .or_else(|| files.iter().next())
            .map(|(n, _)| n.clone())
            .context("no config files")?,
        many => bail!(
            "`{}` is defined in several config files ({}); edit them by hand",
            parent
                .iter()
                .chain([&key])
                .copied()
                .collect::<Vec<_>>()
                .join("."),
            many.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    let text = &files[&target];
    let root =
        CstRootNode::parse(text, &parse_options()).map_err(|e| anyhow::anyhow!("{target}: {e}"))?;
    let obj = object_at(&root, parent, true).context("config root is not an object")?;
    match obj.get(key) {
        Some(p) => p.set_value(to_input(value)),
        None => {
            obj.append(key, to_input(value));
        }
    }
    let mut out = files.clone();
    out.insert(target, root.to_string());
    Ok(out)
}

/// Current value of `parent.key` merged across fragments the way the loader merges
/// (arrays concatenate): from the parsed config, as JSON.
pub fn section(cfg: &Config, parent: &[&str], key: &str) -> Value {
    let mut v = serde_json::to_value(cfg).unwrap_or_default();
    for k in parent {
        v = v.get(*k).cloned().unwrap_or(Value::Null);
    }
    v.get(key).cloned().unwrap_or(Value::Null)
}

/// One step from the root to an array element: an object key, an object in an array whose
/// `field` equals `value`, or a string element equal to the value.
#[derive(Debug, Clone, Copy)]
pub enum Sel<'a> {
    Key(&'a str),
    Named(&'a str, &'a str),
    Str(&'a str),
}

fn node_str(n: &jsonc_parser::cst::CstNode) -> Option<String> {
    n.as_string_lit().and_then(|s| s.decoded_value().ok())
}

/// The array element addressed by `path` (last step must be `Named` or `Str`).
fn element_at(root: &CstRootNode, path: &[Sel]) -> Option<jsonc_parser::cst::CstNode> {
    let mut cur = root.value()?;
    for s in path {
        cur = match *s {
            Sel::Key(k) => cur.as_object()?.get(k)?.value()?,
            Sel::Named(f, v) => cur.as_array()?.elements().into_iter().find(|e| {
                e.as_object()
                    .and_then(|o| o.get(f)?.value())
                    .and_then(|x| node_str(&x))
                    .as_deref()
                    == Some(v)
            })?,
            Sel::Str(v) => cur
                .as_array()?
                .elements()
                .into_iter()
                .find(|e| node_str(e).as_deref() == Some(v))?,
        };
    }
    Some(cur)
}

/// Name of the (first) source file defining the element at `path`.
pub fn locate(files: &BTreeMap<String, String>, path: &[Sel]) -> Option<String> {
    files
        .iter()
        .find(|(_, t)| {
            CstRootNode::parse(t, &parse_options())
                .ok()
                .is_some_and(|r| element_at(&r, path).is_some())
        })
        .map(|(n, _)| n.clone())
}

/// Remove the array element at `path` in place (comments on the other elements and
/// everywhere else survive). Returns the new file set and the edited file.
pub fn remove_element(
    files: &BTreeMap<String, String>,
    path: &[Sel],
) -> Result<(BTreeMap<String, String>, String)> {
    for (name, text) in files {
        let root = CstRootNode::parse(text, &parse_options())
            .map_err(|e| anyhow::anyhow!("{name}: {e}"))?;
        if let Some(el) = element_at(&root, path) {
            el.remove();
            let mut out = files.clone();
            out.insert(name.clone(), root.to_string());
            return Ok((out, name.clone()));
        }
    }
    bail!("not found in the config files: {path:?}")
}

/// Append `value` to the array `parent.key` (created if missing) in the fragment that already
/// defines it (first one, sorted), else the one defining `parent`, else the first file.
pub fn append_element(
    files: &BTreeMap<String, String>,
    parent: &[&str],
    key: &str,
    value: &Value,
) -> Result<BTreeMap<String, String>> {
    let parsed = |t: &str| CstRootNode::parse(t, &parse_options()).ok();
    let target = files
        .iter()
        .find(|(_, t)| has_key(t, parent, key))
        .or_else(|| {
            files.iter().find(|(_, t)| {
                parsed(t)
                    .and_then(|r| object_at(&r, parent, false))
                    .is_some()
            })
        })
        .or_else(|| files.iter().next())
        .map(|(n, _)| n.clone())
        .context("no config files")?;
    let root = CstRootNode::parse(&files[&target], &parse_options())
        .map_err(|e| anyhow::anyhow!("{target}: {e}"))?;
    let obj = object_at(&root, parent, true).context("config root is not an object")?;
    obj.array_value_or_set(key).append(to_input(value));
    let mut out = files.clone();
    out.insert(target, root.to_string());
    Ok(out)
}

/// Set `field` of the object element at `path` (last step `Named`), keeping comments.
pub fn set_element_field(
    files: &BTreeMap<String, String>,
    path: &[Sel],
    field: &str,
    value: &Value,
) -> Result<(BTreeMap<String, String>, String)> {
    for (name, text) in files {
        let root = CstRootNode::parse(text, &parse_options())
            .map_err(|e| anyhow::anyhow!("{name}: {e}"))?;
        if let Some(el) = element_at(&root, path) {
            let o = el.as_object().context("element is not an object")?;
            match o.get(field) {
                Some(p) => p.set_value(to_input(value)),
                None => {
                    o.append(field, to_input(value));
                }
            }
            let mut out = files.clone();
            out.insert(name.clone(), root.to_string());
            return Ok((out, name.clone()));
        }
    }
    bail!("not found in the config files: {path:?}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn append_and_set_field_keep_comments() {
        let f = BTreeMap::from([(
            "w.jsonc".to_string(),
            "// top\n{\n  \"api\": { \"tokens\": [] } // api\n}\n".to_string(),
        )]);
        let out = append_element(
            &f,
            &["api"],
            "users",
            &json!({"name": "a", "role": "admin", "password_hash": "$argon2id$x"}),
        )
        .unwrap();
        let out = append_element(
            &out,
            &["api"],
            "users",
            &json!({"name": "b", "password_hash": "$argon2id$y"}),
        )
        .unwrap();
        let (out, _) = set_element_field(
            &out,
            &[Sel::Key("api"), Sel::Key("users"), Sel::Named("name", "a")],
            "password_hash",
            &json!("$argon2id$z"),
        )
        .unwrap();
        let t = &out["w.jsonc"];
        assert!(t.starts_with("// top\n") && t.contains("// api"), "{t}");
        let c = validate(&out).unwrap();
        assert_eq!(
            c.api
                .users
                .iter()
                .map(|u| (u.name.as_str(), u.password_hash.as_str()))
                .collect::<Vec<_>>(),
            [("a", "$argon2id$z"), ("b", "$argon2id$y")]
        );
        assert!(
            set_element_field(
                &out,
                &[Sel::Key("api"), Sel::Key("users"), Sel::Named("name", "zz")],
                "role",
                &json!("read")
            )
            .is_err()
        );
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn remove_element_keeps_neighbour_comments() {
        let f = BTreeMap::from([(
            "w.jsonc".to_string(),
            "{\n  \"rewrites\": [\n    { \"name\": \"a.lan\", \"answer\": \"10.0.0.1\" }, // keep a\n    { \"name\": \"b.lan\", \"answer\": \"10.0.0.2\" } // drop b\n  ],\n  \"blocking\": { \"groups\": [ { \"name\": \"g\", \"clients\": [], \"allow\": [\"x.com\", /* why y */ \"y.com\"] } ] }\n}\n"
                .to_string(),
        )]);
        assert_eq!(
            locate(&f, &[Sel::Key("rewrites"), Sel::Named("name", "b.lan")]).as_deref(),
            Some("w.jsonc")
        );
        let (out, file) =
            remove_element(&f, &[Sel::Key("rewrites"), Sel::Named("name", "b.lan")]).unwrap();
        assert_eq!(file, "w.jsonc");
        let (out, _) = remove_element(
            &out,
            &[
                Sel::Key("blocking"),
                Sel::Key("groups"),
                Sel::Named("name", "g"),
                Sel::Key("allow"),
                Sel::Str("x.com"),
            ],
        )
        .unwrap();
        let t = &out["w.jsonc"];
        assert!(
            t.contains("// keep a")
                && t.contains("/* why y */")
                && !t.contains("b.lan")
                && !t.contains("x.com"),
            "{t}"
        );
        let c = validate(&out).unwrap();
        assert_eq!(
            (c.rewrites.len(), c.blocking.groups[0].allow.clone()),
            (1, vec!["y.com".to_string()])
        );
        assert!(remove_element(&out, &[Sel::Key("rewrites"), Sel::Named("name", "nope")]).is_err());
    }

    #[test]
    fn set_section_keeps_comments() {
        let f = BTreeMap::from([(
            "w.jsonc".to_string(),
            "// top comment\n{\n  \"rewrites\": [], // trailing\n  \"blocking\": { \"groups\": [ { \"name\": \"a\", \"clients\": [\"10.0.0.0/8\"] } ] },\n}\n".to_string(),
        )]);
        let out = set_section(
            &f,
            &["blocking"],
            "groups",
            &json!([{"name": "b", "clients": ["10.1.0.0/16"]}]),
        )
        .unwrap();
        let t = &out["w.jsonc"];
        assert!(t.starts_with("// top comment\n"), "{t}");
        assert!(t.contains("// trailing"), "{t}");
        let c = validate(&out).unwrap();
        assert_eq!(c.blocking.groups[0].name, "b");
        // Creates a missing parent and key.
        let f = BTreeMap::from([("w.jsonc".to_string(), "{ /* x */ }".to_string())]);
        let out = set_section(
            &f,
            &["blocking"],
            "lists",
            &json!({"l": {"url": "https://x/l.txt"}}),
        )
        .unwrap();
        assert!(out["w.jsonc"].contains("/* x */"));
        assert!(validate(&out).unwrap().blocking.lists.contains_key("l"));
    }

    #[test]
    fn set_section_directory_rules() {
        let f = BTreeMap::from([
            (
                "10-base.jsonc".to_string(),
                "{ \"rewrites\": [] }".to_string(),
            ),
            (
                "20-blocking.jsonc".to_string(),
                "{ \"blocking\": { \"groups\": [] } }".to_string(),
            ),
        ]);
        let out = set_section(
            &f,
            &["blocking"],
            "groups",
            &json!([{"name": "g", "clients": []}]),
        )
        .unwrap();
        assert_eq!(
            out["10-base.jsonc"], f["10-base.jsonc"],
            "other fragment untouched"
        );
        assert!(out["20-blocking.jsonc"].contains("\"g\""));
        let split = BTreeMap::from([
            ("a.jsonc".to_string(), "{ \"rewrites\": [] }".to_string()),
            ("b.jsonc".to_string(), "{ \"rewrites\": [] }".to_string()),
        ]);
        assert!(
            set_section(&split, &[], "rewrites", &json!([]))
                .unwrap_err()
                .to_string()
                .contains("several")
        );
    }

    #[test]
    fn failed_directory_write_leaves_original_sources() {
        let dir = std::env::temp_dir().join(format!("warren-write-{}", random_hex(8)));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("a.json"), "old").unwrap();
        std::fs::write(dir.join("obsolete.json"), "keep").unwrap();
        // Staging succeeds, but the last rename cannot replace a directory.
        std::fs::create_dir(dir.join("z.json")).unwrap();
        let files = BTreeMap::from([
            ("a.json".into(), "changed".into()),
            ("b.json".into(), "new".into()),
            ("z.json".into(), "blocked".into()),
        ]);
        assert!(write_sources(&dir, true, &files).is_err());
        assert_eq!(std::fs::read(dir.join("a.json")).unwrap(), b"old");
        assert_eq!(std::fs::read(dir.join("obsolete.json")).unwrap(), b"keep");
        assert!(dir.join("z.json").is_dir());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn names_and_write() {
        assert!(check_name("../x.jsonc").is_err());
        assert!(check_name(".hidden.jsonc").is_err());
        assert!(check_name("x.txt").is_err());
        check_name("10-a.jsonc").unwrap();
        let d = std::env::temp_dir().join(format!("warren-api-edit-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("old.jsonc"), "{}").unwrap();
        std::fs::write(d.join("keep.txt"), "x").unwrap();
        write_sources(
            &d,
            true,
            &BTreeMap::from([("new.jsonc".to_string(), "{}".to_string())]),
        )
        .unwrap();
        assert!(
            !d.join("old.jsonc").exists()
                && d.join("new.jsonc").exists()
                && d.join("keep.txt").exists()
        );
        std::fs::remove_dir_all(&d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn copied_backup_is_private_and_never_follows_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = std::env::temp_dir().join(format!("warren-backup-{}", random_hex(8)));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("warren.jsonc");
        let prior = dir.join("backup");
        fs::write(&file, "original").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let backup = copy_backup(&file, prior.clone()).unwrap();
        fs::write(&file, "changed").unwrap();
        assert_eq!(fs::read(&prior).unwrap(), b"original");
        assert_eq!(
            fs::metadata(&prior).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(backup);
        assert!(!prior.exists());

        let link = dir.join("link");
        symlink(&file, &link).unwrap();
        assert!(copy_backup(&link, prior.clone()).is_err());
        assert!(!prior.exists());
        assert!(copy_backup(&file, link.clone()).is_err());
        assert!(link.is_symlink());
        assert_eq!(fs::read(&file).unwrap(), b"changed");
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn write_sources_preserves_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("warren-api-edit-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("warren.jsonc");
        std::fs::write(&f, "{}").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_sources(
            &f,
            false,
            &BTreeMap::from([("warren.jsonc".to_string(), "{\"rewrites\": []}".to_string())]),
        )
        .unwrap();
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "single-file permissions must be preserved");

        let sub = d.join("conf.d");
        std::fs::create_dir_all(&sub).unwrap();
        let frag = sub.join("10-main.jsonc");
        std::fs::write(&frag, "{}").unwrap();
        std::fs::set_permissions(&frag, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_sources(
            &sub,
            true,
            &BTreeMap::from([(
                "10-main.jsonc".to_string(),
                "{\"rewrites\": []}".to_string(),
            )]),
        )
        .unwrap();
        let mode = std::fs::metadata(&frag).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "directory-mode permissions must be preserved");

        // Newly created config files default to 0o600 (single-file and directory mode).
        let fresh_file = d.join("fresh.jsonc");
        write_sources(
            &fresh_file,
            false,
            &BTreeMap::from([("fresh.jsonc".to_string(), "{}".to_string())]),
        )
        .unwrap();
        let mode = std::fs::metadata(&fresh_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "newly created single-file config must be 0o600"
        );

        write_sources(
            &sub,
            true,
            &BTreeMap::from([
                ("10-main.jsonc".to_string(), "{}".to_string()),
                ("20-new.jsonc".to_string(), "{}".to_string()),
            ]),
        )
        .unwrap();
        let mode_existing = std::fs::metadata(&frag).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_existing, 0o640,
            "existing fragment permissions must remain 0o640"
        );
        let mode_new = std::fs::metadata(sub.join("20-new.jsonc"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode_new, 0o600,
            "newly created directory fragment must be 0o600"
        );
        std::fs::remove_dir_all(&d).ok();
    }
}
