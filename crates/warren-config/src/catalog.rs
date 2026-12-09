//! Curated blocklist catalog (data only; never consulted on the DNS path).
//!
//! Defaults are embedded from `catalog.jsonc`. `blocking.catalog_file` points at an optional JSONC
//! file of the same shape whose providers / lists replace or add to the built-in ones by `id`.
//! Configured lists are matched to catalog entries by URL ([`url_key`]), so a list added by hand
//! with a mirror URL (raw.githubusercontent.com vs jsDelivr, another format of the same list) is
//! still recognized.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, LazyLock, RwLock};

use anyhow::{Context, Result, bail, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::ListFormat;

const DATA: &str = include_str!("catalog.jsonc");

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub homepage: String,
    pub license: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub provider: String,
    /// Section inside the provider (e.g. `Multi tiers`, `Security`).
    pub group: String,
    pub description: String,
    #[serde(default)]
    pub recommended: bool,
    /// Approximate entry count published by the provider (for estimates only).
    pub entries: u64,
    /// URL of the variant warren parses best (added to the config on enable).
    pub url: String,
    /// Other published formats (`wildcard`, `adblock`, ...), also recognized as enabled.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub urls: BTreeMap<String, String>,
    /// Explicit list format for the config (`auto` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<ListFormat>,
    /// Ids fully contained in this list: selecting both is redundant.
    #[serde(default)]
    pub includes: Vec<String>,
    /// Lists sharing a value are alternatives (pick one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive: Option<String>,
    /// Support caveat shown in the UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caveat: Option<String>,
    /// Defaults to the provider's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Defaults to the provider's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

impl Entry {
    /// `url` plus every alternative format URL.
    pub fn all_urls(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.url.as_str()).chain(self.urls.values().map(String::as_str))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub version: u32,
    #[serde(default)]
    pub updated: String,
    pub providers: Vec<Provider>,
    pub lists: Vec<Entry>,
}

/// Override file: same shape, every part optional.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Partial {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    updated: Option<String>,
    #[serde(default)]
    providers: Vec<Provider>,
    #[serde(default)]
    lists: Vec<Entry>,
}

impl Catalog {
    pub fn parse(text: &str, name: &str) -> Result<Self> {
        let mut c: Catalog = super::parse_jsonc(text, name)?;
        c.fill_defaults();
        c.validate()
            .with_context(|| format!("{name}: invalid catalog"))?;
        Ok(c)
    }

    fn fill_defaults(&mut self) {
        let p: BTreeMap<String, Provider> = self
            .providers
            .iter()
            .map(|p| (p.id.clone(), p.clone()))
            .collect();
        for e in &mut self.lists {
            if let Some(p) = p.get(&e.provider) {
                e.homepage.get_or_insert_with(|| p.homepage.clone());
                e.license.get_or_insert_with(|| p.license.clone());
            }
        }
    }

    /// Ids unique, providers known, URLs https, `includes` reference real ids (not self).
    pub fn validate(&self) -> Result<()> {
        let mut pids = BTreeSet::new();
        for p in &self.providers {
            ensure!(
                !p.id.is_empty() && pids.insert(p.id.as_str()),
                "duplicate or empty provider id {:?}",
                p.id
            );
            ensure!(
                p.homepage.starts_with("https://"),
                "provider {}: homepage must be https",
                p.id
            );
        }
        let mut ids = BTreeSet::new();
        let mut keys: BTreeMap<String, &str> = BTreeMap::new();
        for e in &self.lists {
            ensure!(
                valid_id(&e.id),
                "bad list id {:?} (lowercase letters, digits, '-')",
                e.id
            );
            ensure!(ids.insert(e.id.as_str()), "duplicate list id {}", e.id);
            ensure!(
                pids.contains(e.provider.as_str()),
                "list {}: unknown provider {}",
                e.id,
                e.provider
            );
            ensure!(
                !e.name.is_empty() && !e.group.is_empty(),
                "list {}: name and group are required",
                e.id
            );
            for u in e.all_urls() {
                ensure!(
                    u.starts_with("https://") && u.len() > 8,
                    "list {}: url must be https: {u}",
                    e.id
                );
                if let Some(other) = keys.insert(url_key(u), &e.id) {
                    bail!("list {}: url {u} already used by {other}", e.id);
                }
            }
        }
        for e in &self.lists {
            for i in &e.includes {
                ensure!(i != &e.id, "list {} includes itself", e.id);
                ensure!(
                    ids.contains(i.as_str()),
                    "list {}: includes unknown id {i}",
                    e.id
                );
            }
        }
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.lists.iter().find(|e| e.id == id)
    }

    /// Catalog id whose url (any format) matches `url`.
    pub fn match_url(&self, url: &str) -> Option<&Entry> {
        let k = url_key(url);
        self.lists
            .iter()
            .find(|e| e.all_urls().any(|u| url_key(u) == k))
    }

    /// Transitive closure of `includes` for `id` (excluding `id`).
    pub fn included_by(&self, id: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut todo = vec![id.to_string()];
        while let Some(x) = todo.pop() {
            if let Some(e) = self.get(&x) {
                for i in &e.includes {
                    if i != id && out.insert(i.clone()) {
                        todo.push(i.clone());
                    }
                }
            }
        }
        out
    }

    fn merge(&mut self, p: Partial) {
        if let Some(v) = p.version {
            self.version = v;
        }
        if let Some(u) = p.updated {
            self.updated = u;
        }
        for x in p.providers {
            match self.providers.iter_mut().find(|y| y.id == x.id) {
                Some(y) => *y = x,
                None => self.providers.push(x),
            }
        }
        for x in p.lists {
            match self.lists.iter_mut().find(|y| y.id == x.id) {
                Some(y) => *y = x,
                None => self.lists.push(x),
            }
        }
    }
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Comparable form of a list URL: scheme dropped, host lowercased, trailing `/` removed,
/// and GitHub mirrors folded together (`raw.githubusercontent.com/o/r/[refs/heads/]branch/p`,
/// `cdn.jsdelivr.net/gh/o/r@ver/p` and `o.github.io/r/p` all become `gh/o/r/p`).
pub fn url_key(url: &str) -> String {
    let s = url.trim();
    let s = s.split_once("://").map(|(_, r)| r).unwrap_or(s);
    let (host, path) = s.split_once('/').unwrap_or((s, ""));
    let host = host.to_ascii_lowercase();
    let path = path.trim_end_matches('/');
    let seg: Vec<&str> = path.split('/').collect();
    let gh = |o: &str, r: &str, rest: &[&str]| {
        format!(
            "gh/{}/{}/{}",
            o.to_ascii_lowercase(),
            r.to_ascii_lowercase(),
            rest.join("/")
        )
    };
    match host.as_str() {
        "raw.githubusercontent.com" if seg.len() >= 4 => {
            let rest = if seg[2] == "refs" && seg.len() >= 6 && seg[3] == "heads" {
                &seg[5..]
            } else {
                &seg[3..]
            };
            gh(seg[0], seg[1], rest)
        }
        "cdn.jsdelivr.net" if seg.len() >= 4 && seg[0] == "gh" => {
            let repo = seg[2].split('@').next().unwrap_or(seg[2]);
            gh(seg[1], repo, &seg[3..])
        }
        h if h.ends_with(".github.io") && seg.len() >= 2 => {
            gh(h.trim_end_matches(".github.io"), seg[0], &seg[1..])
        }
        _ => format!("{host}/{path}"),
    }
}

static BUILTIN: LazyLock<Arc<Catalog>> = LazyLock::new(|| {
    Arc::new(Catalog::parse(DATA, "catalog.jsonc").expect("embedded catalog.jsonc is valid"))
});
#[cfg(not(test))]
static OVERRIDE: RwLock<Option<Arc<Catalog>>> = RwLock::new(None);

// Tests run on separate threads and Config::load resets the catalog override, so keep it
// per thread there to stop tests racing on it (mirrors services::OVERRIDE).
#[cfg(test)]
thread_local! {
    static OVERRIDE: RwLock<Option<Arc<Catalog>>> = const { RwLock::new(None) };
}

#[cfg(not(test))]
fn with_override<R>(f: impl FnOnce(&RwLock<Option<Arc<Catalog>>>) -> R) -> R {
    f(&OVERRIDE)
}
#[cfg(test)]
fn with_override<R>(f: impl FnOnce(&RwLock<Option<Arc<Catalog>>>) -> R) -> R {
    OVERRIDE.with(f)
}

/// The active catalog (embedded, or embedded + `blocking.catalog_file`).
pub fn get() -> Arc<Catalog> {
    with_override(|o| o.read().unwrap().clone()).unwrap_or_else(|| BUILTIN.clone())
}

fn load_override(path: &Path) -> Result<Arc<Catalog>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let user: Partial = super::parse_jsonc(&text, &path.display().to_string())?;
    let mut c = (**BUILTIN).clone();
    c.merge(user);
    c.fill_defaults();
    c.validate()
        .with_context(|| format!("{}: invalid catalog", path.display()))?;
    Ok(Arc::new(c))
}

/// Validate an optional catalog override file against the embedded catalog without modifying
/// the process-wide override.
pub fn validate_override(path: Option<&Path>) -> Result<()> {
    if let Some(p) = path {
        load_override(p)?;
    }
    Ok(())
}

/// Install `path` over the embedded catalog (`None` restores it). The merged result is validated.
pub fn set_override(path: Option<&Path>) -> Result<()> {
    let next = match path {
        None => None,
        Some(p) => Some(load_override(p)?),
    };
    with_override(|o| *o.write().unwrap() = next);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_is_valid() {
        let c = Catalog::parse(DATA, "catalog.jsonc").unwrap();
        assert_eq!(c.providers[0].id, "hagezi", "hagezi first");
        for id in [
            "hagezi-light",
            "hagezi-normal",
            "hagezi-pro",
            "hagezi-pro-plus",
            "hagezi-ultimate",
            "hagezi-tif",
            "hagezi-tif-medium",
            "hagezi-tif-mini",
            "hagezi-fake",
            "hagezi-popupads",
            "hagezi-bypass",
            "hagezi-doh",
            "hagezi-nosafesearch",
            "hagezi-dyndns",
            "hagezi-hoster",
            "hagezi-spam-tlds",
            "hagezi-nsfw",
            "hagezi-gambling",
            "hagezi-social",
            "hagezi-anti-piracy",
            "hagezi-native-amazon",
            "hagezi-native-apple",
            "hagezi-native-samsung",
            "hagezi-native-xiaomi",
            "hagezi-native-tiktok",
            "hagezi-native-winoffice",
            "hagezi-native-lgwebos",
            "hagezi-native-vivo",
            "hagezi-native-oppo-realme",
            "hagezi-native-roku",
            "hagezi-native-huawei",
            "oisd-small",
            "oisd-big",
            "oisd-nsfw",
            "1hosts-lite",
            "1hosts-xtra",
            "stevenblack-unified",
            "adguard-dns",
            "easylist",
            "easyprivacy",
            "urlhaus",
            "phishing-army",
            "firebog-kadhosts",
            "blp-ads",
        ] {
            let e = c.get(id).unwrap_or_else(|| panic!("missing {id}"));
            assert!(
                e.entries > 0 && e.homepage.is_some() && e.license.is_some(),
                "{id}"
            );
        }
        // every entry is https and includes resolve (validate() already checks; assert explicitly)
        for e in &c.lists {
            assert!(e.all_urls().all(|u| u.starts_with("https://")), "{}", e.id);
            for i in &e.includes {
                assert!(c.get(i).is_some(), "{} -> {i}", e.id);
            }
        }
        assert!(c.included_by("hagezi-pro-plus").contains("hagezi-pro"));
        assert!(
            c.included_by("hagezi-ultimate").contains("hagezi-normal"),
            "transitive"
        );
        assert!(
            c.get("hagezi-pro").unwrap().recommended && c.get("hagezi-tif").unwrap().recommended
        );
    }

    #[test]
    fn validation_rejects_bad_catalogs() {
        let base = |lists: &str| {
            format!(
                r#"{{"version":1,"providers":[{{"id":"p","name":"P","homepage":"https://p","license":"MIT"}}],"lists":[{lists}]}}"#
            )
        };
        let e = |id: &str, url: &str, inc: &str| {
            format!(
                r#"{{"id":"{id}","name":"n","provider":"p","group":"g","description":"d","entries":1,"url":"{url}","includes":[{inc}]}}"#
            )
        };
        assert!(Catalog::parse(&base(&e("a", "https://x/a", "")), "t").is_ok());
        let dup = format!(
            "{},{}",
            e("a", "https://x/a", ""),
            e("a", "https://x/b", "")
        );
        assert!(
            Catalog::parse(&base(&dup), "t")
                .unwrap_err()
                .to_string()
                .contains("invalid")
        );
        assert!(
            format!("{:#}", Catalog::parse(&base(&dup), "t").unwrap_err())
                .contains("duplicate list id")
        );
        assert!(
            format!(
                "{:#}",
                Catalog::parse(&base(&e("a", "http://x/a", "")), "t").unwrap_err()
            )
            .contains("https")
        );
        assert!(
            format!(
                "{:#}",
                Catalog::parse(&base(&e("a", "https://x/a", r#""zz""#)), "t").unwrap_err()
            )
            .contains("unknown id zz")
        );
        assert!(
            format!(
                "{:#}",
                Catalog::parse(&base(&e("a", "https://x/a", r#""a""#)), "t").unwrap_err()
            )
            .contains("itself")
        );
        assert!(
            format!(
                "{:#}",
                Catalog::parse(&base(&e("A b", "https://x/a", "")), "t").unwrap_err()
            )
            .contains("bad list id")
        );
        let same_url = format!(
            "{},{}",
            e("a", "https://x/a", ""),
            e("b", "https://x/a/", "")
        );
        assert!(
            format!("{:#}", Catalog::parse(&base(&same_url), "t").unwrap_err())
                .contains("already used")
        );
    }

    #[test]
    fn url_keys_fold_mirrors() {
        let c = get();
        // what Tower runs (2026-12-02)
        for (u, id) in [
            (
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro.plus-onlydomains.txt",
                "hagezi-pro-plus",
            ),
            (
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif-onlydomains.txt",
                "hagezi-tif",
            ),
            (
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/hoster-onlydomains.txt",
                "hagezi-hoster",
            ),
            (
                "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/refs/heads/master/SmartTV.txt",
                "perflyst-smarttv",
            ),
            // mirrors / other formats
            (
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt",
                "hagezi-pro",
            ),
            (
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@main/adblock/pro.plus.txt",
                "hagezi-pro-plus",
            ),
            (
                "https://perflyst.github.io/PiHoleBlocklist/SmartTV.txt",
                "perflyst-smarttv",
            ),
            ("HTTPS://BIG.OISD.NL/", "oisd-big"),
        ] {
            assert_eq!(c.match_url(u).map(|e| e.id.as_str()), Some(id), "{u}");
        }
        assert!(c.match_url("https://example.com/list.txt").is_none());
    }

    #[test]
    fn override_file_replaces_and_adds() {
        let p = std::env::temp_dir().join(format!("warren-catalog-{}.jsonc", std::process::id()));
        std::fs::write(&p, r#"// mine
{ "lists": [ { "id": "my-list", "name": "Mine", "provider": "hagezi", "group": "Custom", "description": "x", "entries": 5, "url": "https://example.com/l.txt", "includes": ["hagezi-pro"] } ] }"#).unwrap();
        set_override(Some(&p)).unwrap();
        assert_eq!(
            get().get("my-list").unwrap().license.as_deref(),
            Some("GPL-3.0")
        );
        assert!(get().get("hagezi-pro").is_some());
        std::fs::write(&p, r#"{ "lists": [ { "id": "bad", "name": "B", "provider": "nope", "group": "g", "description": "", "entries": 1, "url": "https://e/x", "includes": [] } ] }"#).unwrap();
        assert!(set_override(Some(&p)).is_err());
        set_override(None).unwrap();
        assert!(get().get("my-list").is_none());
        std::fs::remove_file(p).ok();
    }
}
