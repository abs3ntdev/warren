//! Service bundles: service name -> suffix-matched domains.
//!
//! Defaults are embedded from `services.jsonc`. `blocking.services_file` points at an optional
//! JSONC file of the same shape whose entries replace or add bundles by name.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};

const DATA: &str = include_str!("services.jsonc");

type Map = BTreeMap<String, Vec<String>>;

fn builtin() -> Map {
    crate::config::parse_jsonc(DATA, "services.jsonc").expect("embedded services.jsonc is valid")
}

static BUILTIN: std::sync::LazyLock<Arc<Map>> = std::sync::LazyLock::new(|| Arc::new(builtin()));

#[cfg(not(test))]
static OVERRIDE: RwLock<Option<Arc<Map>>> = RwLock::new(None);

// Tests run on separate threads and every config validation resets the override, so keep it
// per thread there to stop tests racing on it.
#[cfg(test)]
thread_local! {
    static OVERRIDE: RwLock<Option<Arc<Map>>> = const { RwLock::new(None) };
}

#[cfg(not(test))]
fn with_override<R>(f: impl FnOnce(&RwLock<Option<Arc<Map>>>) -> R) -> R {
    f(&OVERRIDE)
}
#[cfg(test)]
fn with_override<R>(f: impl FnOnce(&RwLock<Option<Arc<Map>>>) -> R) -> R {
    OVERRIDE.with(f)
}

fn all() -> Arc<Map> {
    with_override(|o| o.read().unwrap().clone()).unwrap_or_else(|| BUILTIN.clone())
}

/// Load bundles from `path` merged over the embedded defaults (`None` returns the embedded
/// defaults), without modifying the process-wide override. Names are lowercased; domains are
/// validated.
pub fn load_from_override(path: Option<&Path>) -> Result<Arc<BTreeMap<String, Vec<String>>>> {
    let Some(p) = path else {
        return Ok(BUILTIN.clone());
    };
    let text = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
    let user: Map = crate::config::parse_jsonc(&text, &p.display().to_string())?;
    let mut m = builtin();
    for (k, v) in user {
        for d in &v {
            anyhow::ensure!(
                crate::blocking::parse::normalize_name(d).is_some(),
                "{}: service {k}: invalid domain {d:?}",
                p.display()
            );
        }
        m.insert(k.to_ascii_lowercase(), v);
    }
    Ok(Arc::new(m))
}

/// Install bundles from `path` over the embedded defaults (`None` restores the defaults).
/// Names are lowercased; domains are validated.
pub fn set_override(path: Option<&Path>) -> Result<()> {
    let next = match path {
        None => None,
        Some(_) => Some(load_from_override(path)?),
    };
    with_override(|o| *o.write().unwrap() = next);
    Ok(())
}

/// Domains of service `name` (case-insensitive), `None` if unknown.
pub fn domains(name: &str) -> Option<Vec<String>> {
    all().get(&name.to_ascii_lowercase()).cloned()
}

/// Known service names, sorted.
pub fn names() -> Vec<String> {
    all().keys().cloned().collect()
}

/// Domains of every listed service (unknown names skipped; config validation rejects them).
pub fn expand(names: &[String]) -> Vec<String> {
    let m = all();
    names
        .iter()
        .filter_map(|n| m.get(&n.to_ascii_lowercase()))
        .flatten()
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn bundles_load_and_are_valid() {
        let want = [
            "youtube",
            "tiktok",
            "instagram",
            "facebook",
            "reddit",
            "twitch",
            "discord",
            "roblox",
            "fortnite",
            "netflix",
            "snapchat",
            "x",
        ];
        let m = super::builtin();
        for s in want {
            let d = m.get(s).unwrap_or_else(|| panic!("missing {s}"));
            assert!(!d.is_empty());
            for x in d {
                assert!(
                    crate::blocking::parse::normalize_name(x).is_some_and(|n| *n == **x),
                    "{s}: {x}"
                );
            }
        }
        assert_eq!(m.len(), want.len());
    }

    #[test]
    fn override_file() {
        let p = std::env::temp_dir().join(format!("warren-svc-{}.jsonc", std::process::id()));
        std::fs::write(
            &p,
            "// mine\n{ \"X\": [\"x.example\"], \"myspace\": [\"myspace.com\"], }",
        )
        .unwrap();
        super::set_override(Some(&p)).unwrap();
        assert_eq!(super::domains("x").unwrap(), vec!["x.example"]);
        assert!(super::domains("myspace").is_some() && super::domains("tiktok").is_some());
        std::fs::write(&p, "{ \"bad\": [\"not a domain\"] }").unwrap();
        assert!(super::set_override(Some(&p)).is_err());
        super::set_override(None).unwrap();
        assert!(super::domains("myspace").is_none());
        assert!(
            super::domains("x")
                .unwrap()
                .contains(&"twitter.com".to_string())
        );
        std::fs::remove_file(p).ok();
    }
}
