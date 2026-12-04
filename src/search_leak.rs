//! Search-domain leaks: `<public fqdn>.<local suffix>` queries such as
//! `o4507249693229056.ingest.us.sentry.io.lan`, sent by clients that append their DHCP search
//! domain to a name after the real lookup failed (or was blocked). They are noise in the logs and
//! a wasted round trip to the local forwarder.
//!
//! Detection runs off the query path (the log drain thread tags them, `query-log-ext` bit 2).
//! Answering them locally (`search_leaks.answer`) is opt-in and costs one field load per query
//! when off.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// `search_leaks` config.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct SearchLeaks {
    /// Local search suffixes clients append (e.g. `lan`, `home.arpa`). Empty = detection off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suffixes: Vec<String>,
    /// Answer leaked names with NXDOMAIN locally (no forwarder / upstream round trip). Off by
    /// default: detection only.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub answer: bool,
    /// Negative TTL (SOA minimum) of those NXDOMAIN answers.
    pub negative_ttl: u32,
}

impl Default for SearchLeaks {
    fn default() -> Self {
        Self {
            suffixes: vec![],
            answer: false,
            negative_ttl: 3600,
        }
    }
}

impl SearchLeaks {
    pub fn is_empty(&self) -> bool {
        self.suffixes.is_empty() && !self.answer && self.negative_ttl == 3600
    }
}

/// Normalized suffixes (lowercase, no dots at the ends, non-empty).
pub fn normalize_suffixes(v: &[String]) -> Vec<String> {
    v.iter()
        .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// If `name` (lowercase, no trailing dot) is `<fqdn>.<suffix>` for one of `suffixes` and `<fqdn>`
/// ends in an ICANN public suffix with a registrable label in front (so `printer.lan` and
/// `nas.home.lan` are not leaks, `www.google.com.lan` is), returns `(fqdn, suffix)`.
pub fn leaked<'a>(name: &'a str, suffixes: &'a [String]) -> Option<(&'a str, &'a str)> {
    for s in suffixes {
        let Some(head) = name
            .strip_suffix(s.as_str())
            .and_then(|h| h.strip_suffix('.'))
        else {
            continue;
        };
        if head.is_empty() || !head.contains('.') {
            continue;
        }
        let Some(ps) = psl::suffix(head.as_bytes()) else {
            continue;
        };
        if ps.typ() != Some(psl::Type::Icann) || !ps.is_known() {
            continue;
        }
        // Need at least one label before the public suffix (`google.com`, not bare `com`).
        let n = ps.as_bytes().len();
        if head.len() > n + 1 && head.as_bytes()[head.len() - n - 1] == b'.' {
            return Some((head, s.as_str()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_public_fqdn_with_local_suffix() {
        let s = normalize_suffixes(&["lan".into(), ".Home.Arpa.".into()]);
        assert_eq!(
            leaked("o4507249693229056.ingest.us.sentry.io.lan", &s),
            Some(("o4507249693229056.ingest.us.sentry.io", "lan"))
        );
        assert_eq!(
            leaked("www.google.com.lan", &s),
            Some(("www.google.com", "lan"))
        );
        assert_eq!(
            leaked("example.co.uk.home.arpa", &s),
            Some(("example.co.uk", "home.arpa"))
        );
        // Real local names are not leaks.
        for n in [
            "printer.lan",
            "nas.home.lan",
            "lan",
            "x.lan",
            "com.lan",
            "co.uk.lan",
            "foo.notatld.lan",
            "router.home.arpa",
            "google.com",
            "google.com.lanx",
            "google.comlan",
        ] {
            assert_eq!(leaked(n, &s), None, "{n}");
        }
    }
}
