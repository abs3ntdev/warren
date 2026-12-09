//! Build identity (binary version + git commit + running plugin hashes) and cross-node
//! version drift.
//!
//! `/health` publishes this node's [`BuildInfo`]; the cluster drift checker
//! records each peer's, and `/status` lists the differences
//! (`build_drift`) so the UI can show a banner when Tower and DietPi run different binaries
//! or plugin modules.

use std::collections::BTreeMap;
use std::sync::{LazyLock, OnceLock, RwLock};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Git commit baked at compile time when `build.rs` sets `WARREN_GIT_SHA`, else `"dev"`.
pub const COMMIT: &str = match option_env!("WARREN_GIT_SHA") {
    Some(s) => s,
    None => "dev",
};
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

static COMMIT_OVERRIDE: OnceLock<&'static str> = OnceLock::new();

/// Set the process-wide build commit SHA (e.g. from the binary crate's `main.rs`).
pub fn init_commit(sha: &'static str) {
    let _ = COMMIT_OVERRIDE.set(sha);
}

/// Active build commit SHA (set via [`init_commit`], falling back to [`COMMIT`]).
pub fn commit() -> &'static str {
    COMMIT_OVERRIDE.get().copied().unwrap_or(COMMIT)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BuildInfo {
    pub version: String,
    pub commit: String,
    /// Running plugin name -> module sha256.
    #[serde(default)]
    pub plugins: BTreeMap<String, String>,
}

static PLUGINS: LazyLock<RwLock<BTreeMap<String, String>>> = LazyLock::new(Default::default);
static PEERS: LazyLock<RwLock<BTreeMap<String, BuildInfo>>> = LazyLock::new(Default::default);

/// Called by the plugin manager after every (re)load.
pub fn set_plugins(m: BTreeMap<String, String>) {
    *PLUGINS.write().unwrap() = m;
}

/// This node's build identity.
pub fn local() -> BuildInfo {
    BuildInfo {
        version: VERSION.into(),
        commit: commit().into(),
        plugins: PLUGINS.read().unwrap().clone(),
    }
}

/// Record a peer's build identity (from its `/health`); `None` forgets it (unreachable).
pub fn set_peer(peer: &str, b: Option<BuildInfo>) {
    let mut m = PEERS.write().unwrap();
    match b {
        Some(b) => m.insert(peer.into(), b),
        None => m.remove(peer),
    };
}

pub fn peer(peer: &str) -> Option<BuildInfo> {
    PEERS.read().unwrap().get(peer).cloned()
}

/// One difference between this node and a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Drift {
    pub peer: String,
    /// `version`, `commit` or `plugin`.
    pub kind: String,
    /// Plugin name for `plugin`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    /// This node's value (`null` = plugin not running here).
    pub ours: Option<String>,
    pub theirs: Option<String>,
}

/// Differences between `ours` and `theirs`. Unknown commits (`unknown`, e.g. a build without
/// git) are not compared; plugins are compared only when both sides run them or one side
/// lacks one the other runs.
pub fn diff(peer: &str, ours: &BuildInfo, theirs: &BuildInfo) -> Vec<Drift> {
    let d = |kind: &str, plugin: Option<&str>, a: Option<&String>, b: Option<&String>| Drift {
        peer: peer.into(),
        kind: kind.into(),
        plugin: plugin.map(String::from),
        ours: a.cloned(),
        theirs: b.cloned(),
    };
    let mut out = vec![];
    if ours.version != theirs.version {
        out.push(d(
            "version",
            None,
            Some(&ours.version),
            Some(&theirs.version),
        ));
    }
    let known = |c: &str| !c.is_empty() && c != "unknown";
    if known(&ours.commit) && known(&theirs.commit) && ours.commit != theirs.commit {
        out.push(d("commit", None, Some(&ours.commit), Some(&theirs.commit)));
    }
    let names: std::collections::BTreeSet<&String> =
        ours.plugins.keys().chain(theirs.plugins.keys()).collect();
    for n in names {
        let (a, b) = (ours.plugins.get(n), theirs.plugins.get(n));
        if a != b {
            out.push(d("plugin", Some(n), a, b));
        }
    }
    out
}

/// Drift against every peer with a known build identity.
pub fn drift(peers: &[String]) -> Vec<Drift> {
    let ours = local();
    peers
        .iter()
        .filter_map(|p| Some(diff(p, &ours, &peer(p)?)))
        .flatten()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(v: &str, c: &str, p: &[(&str, &str)]) -> BuildInfo {
        BuildInfo {
            version: v.into(),
            commit: c.into(),
            plugins: p
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
        }
    }

    #[test]
    fn diff_reports_version_commit_and_plugins() {
        let a = b("0.1.0", "abc", &[("pg", "11"), ("devices", "22")]);
        assert!(diff("p", &a, &a).is_empty());
        let t = b(
            "0.1.1",
            "def",
            &[("pg", "11"), ("devices", "33"), ("insights", "44")],
        );
        let d = diff("p", &a, &t);
        let kinds: Vec<_> = d
            .iter()
            .map(|x| (x.kind.as_str(), x.plugin.as_deref()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("version", None),
                ("commit", None),
                ("plugin", Some("devices")),
                ("plugin", Some("insights"))
            ]
        );
        assert_eq!(d[3].ours, None);
        // Unknown commit is not drift.
        assert!(diff("p", &b("1", "unknown", &[]), &b("1", "abc", &[])).is_empty());
    }

    #[test]
    fn peers_and_plugins_feed_drift() {
        set_plugins([("pg".to_string(), "11".to_string())].into());
        set_peer(
            "http://x:1",
            Some(BuildInfo {
                version: VERSION.into(),
                commit: COMMIT.into(),
                plugins: [("pg".to_string(), "99".to_string())].into(),
            }),
        );
        let d = drift(&["http://x:1".into(), "http://unseen:1".into()]);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].kind, "plugin");
        set_peer("http://x:1", None);
        assert!(drift(&["http://x:1".into()]).is_empty());
        set_plugins(Default::default());
    }
}
