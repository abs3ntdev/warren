//! `capabilities.allow_net`: the sockets a plugin may reach and the names it may resolve.
//!
//! Entries are `host:port`. IP literals are fixed. Names are resolved by the host (system
//! resolver via `tokio::net::lookup_host`, i.e. `/etc/hosts` + `/etc/resolv.conf`; in a
//! docker container that is docker's embedded DNS at 127.0.0.11, which answers container
//! names on user networks and forwards the rest) at load and again through the `net.resolve`
//! import, which a plugin calls before each (re)connect. So a container restarting with a
//! new IP keeps working.
//!
//! Bounds:
//! - Only names listed in `allow_net` (exact host and port) are ever resolved.
//! - Results are cached for [`TTL`]; one lookup per entry at a time (single flight), each
//!   bounded by [`LOOKUP_TIMEOUT`]. A failed lookup keeps serving the last good addresses
//!   and is retried at most every [`FAIL_RETRY`].
//! - `net.resolve` is refused in hot hooks (and `init`): lookups never run on the DNS
//!   request path, only in background hooks (rules, query-log, events, control, blocklist).
//! - Failures warn once per failure streak (then debug), recovery logs at info.
//!
//! Recursion: if the system resolver points at this warren (e.g. `nameserver 127.0.0.1` on
//! a bare-metal node), a lookup becomes an ordinary client query to warren's listener. That
//! is safe: the lookup runs on a blocking thread outside the plugin's instance, hot hooks of
//! the query never call `net.resolve`, and the timeout bounds it. It only shows up in the
//! query log like any other query.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;

/// How long a successful name lookup is reused.
pub const TTL: Duration = Duration::from_secs(30);
/// Upper bound for one lookup.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
/// Minimum interval between lookups of a name that is failing.
pub const FAIL_RETRY: Duration = Duration::from_secs(5);

/// Lowercase, no brackets, no trailing dot.
fn norm_host(h: &str) -> String {
    h.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Parse an `allow_net` entry (`host:port`, `[v6]:port`).
pub fn parse_entry(e: &str) -> Option<(String, u16)> {
    let (h, p) = e.rsplit_once(':')?;
    let port = p.parse::<u16>().ok().filter(|p| *p != 0)?;
    let host = norm_host(h);
    (!host.is_empty() && !host.chars().any(char::is_whitespace)).then_some((host, port))
}

#[derive(Default)]
struct NameState {
    addrs: Vec<SocketAddr>,
    fetched: Option<Instant>,
    failing: bool,
}

struct Entry {
    host: String,
    port: u16,
    /// `Some` for IP literals (never re-resolved).
    literal: Option<SocketAddr>,
    state: tokio::sync::Mutex<NameState>,
}

/// Allowlist with live name resolution.
pub struct NetAllow {
    plugin: String,
    entries: Vec<Entry>,
    /// Current destinations (literals + last good addresses of every name), read by the
    /// socket check on every connect/send.
    current: ArcSwap<Vec<SocketAddr>>,
    /// Serializes rebuilds of `current`.
    rebuild: tokio::sync::Mutex<()>,
}

impl NetAllow {
    pub fn new(plugin: &str, entries: &[String]) -> Self {
        let entries: Vec<Entry> = entries
            .iter()
            .filter_map(|e| parse_entry(e))
            .map(|(host, port)| Entry {
                literal: host
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, port)),
                host,
                port,
                state: Default::default(),
            })
            .collect();
        let n = Self {
            plugin: plugin.to_string(),
            entries,
            current: ArcSwap::from_pointee(vec![]),
            rebuild: tokio::sync::Mutex::new(()),
        };
        n.publish_literals();
        n
    }

    fn publish_literals(&self) {
        let set: BTreeSet<SocketAddr> = self.entries.iter().filter_map(|e| e.literal).collect();
        self.current.store(Arc::new(set.into_iter().collect()));
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// May the plugin connect/send to `addr`?
    pub fn allows(&self, addr: &SocketAddr) -> bool {
        self.current.load().contains(addr)
    }

    /// Current destination set (for tests / diagnostics).
    pub fn current(&self) -> Vec<SocketAddr> {
        self.current.load().as_ref().clone()
    }

    fn entry(&self, host: &str, port: u16) -> Option<&Entry> {
        let h = norm_host(host);
        self.entries.iter().find(|e| e.port == port && e.host == h)
    }

    /// Resolve every name entry (at load). Failures are logged, not fatal: the plugin
    /// resolves again on connect.
    pub async fn resolve_all(&self) {
        for e in &self.entries {
            if e.literal.is_none() {
                let _ = self.resolve_entry(e, true).await;
            }
        }
    }

    /// `net.resolve(host, port)`: addresses for an allowlisted `host:port`.
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let Some(e) = self.entry(host, port) else {
            tracing::warn!(target: "warren::plugin", plugin = %self.plugin, host, port, "net.resolve denied (not in allow_net)");
            return Err(format!("{host}:{port} is not in capabilities.allow_net"));
        };
        if let Some(a) = e.literal {
            return Ok(vec![a]);
        }
        self.resolve_entry(e, false).await
    }

    async fn resolve_entry(&self, e: &Entry, force: bool) -> Result<Vec<SocketAddr>, String> {
        // Single flight: concurrent callers wait for one lookup and then hit the cache.
        let mut st = e.state.lock().await;
        if !force && let Some(t) = st.fetched {
            if !st.failing && t.elapsed() < TTL {
                return Ok(st.addrs.clone());
            }
            // Negative cache: a failing name is retried at most every FAIL_RETRY.
            if st.failing && t.elapsed() < FAIL_RETRY {
                return if st.addrs.is_empty() {
                    Err(format!(
                        "resolving {}:{}: failing, retry in < {}s",
                        e.host,
                        e.port,
                        FAIL_RETRY.as_secs()
                    ))
                } else {
                    Ok(st.addrs.clone())
                };
            }
        }
        let target = format!("{}:{}", e.host, e.port);
        let r = match tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host(target.as_str()))
            .await
        {
            Ok(Ok(it)) => {
                let set: BTreeSet<SocketAddr> = it.collect();
                if set.is_empty() {
                    Err("no addresses".to_string())
                } else {
                    Ok(set.into_iter().collect::<Vec<_>>())
                }
            }
            Ok(Err(err)) => Err(err.to_string()),
            Err(_) => Err(format!("timed out after {} ms", LOOKUP_TIMEOUT.as_millis())),
        };
        st.fetched = Some(Instant::now());
        match r {
            Ok(addrs) => {
                if st.failing {
                    tracing::info!(target: "warren::plugin", plugin = %self.plugin, entry = %target, ?addrs, "allow_net name resolves again");
                }
                st.failing = false;
                let changed = st.addrs != addrs;
                st.addrs = addrs.clone();
                drop(st);
                if changed {
                    self.republish().await;
                }
                Ok(addrs)
            }
            Err(err) => {
                if st.failing {
                    tracing::debug!(target: "warren::plugin", plugin = %self.plugin, entry = %target, "allow_net resolution still failing: {err}");
                } else {
                    tracing::warn!(target: "warren::plugin", plugin = %self.plugin, entry = %target, last_good = ?st.addrs, "allow_net resolution failed: {err} (keeping last good addresses, retry after {}s)", FAIL_RETRY.as_secs());
                }
                st.failing = true;
                if st.addrs.is_empty() {
                    Err(format!("resolving {target}: {err}"))
                } else {
                    Ok(st.addrs.clone())
                }
            }
        }
    }

    async fn republish(&self) {
        let _g = self.rebuild.lock().await;
        let mut set: BTreeSet<SocketAddr> = self.entries.iter().filter_map(|e| e.literal).collect();
        for e in self.entries.iter().filter(|e| e.literal.is_none()) {
            set.extend(e.state.lock().await.addrs.iter().copied());
        }
        self.current.store(Arc::new(set.into_iter().collect()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_entries() {
        assert_eq!(parse_entry("db:5432"), Some(("db".into(), 5432)));
        assert_eq!(
            parse_entry("PostgreSQL18.:5432"),
            Some(("postgresql18".into(), 5432))
        );
        assert_eq!(parse_entry("[::1]:5432"), Some(("::1".into(), 5432)));
        assert_eq!(parse_entry("db"), None);
        assert_eq!(parse_entry("db:0"), None);
        assert_eq!(parse_entry(":5432"), None);
    }

    #[tokio::test]
    async fn literals_allowed_without_lookup() {
        let n = NetAllow::new("t", &["127.0.0.1:5432".into(), "[::1]:53".into()]);
        assert!(n.allows(&sa("127.0.0.1:5432")));
        assert!(n.allows(&sa("[::1]:53")));
        assert!(!n.allows(&sa("127.0.0.1:5433")));
        assert!(!n.allows(&sa("127.0.0.2:5432")));
        assert_eq!(
            n.resolve("127.0.0.1", 5432).await.unwrap(),
            vec![sa("127.0.0.1:5432")]
        );
    }

    #[tokio::test]
    async fn resolve_only_allowlisted_host_and_port() {
        let n = NetAllow::new("t", &["localhost:5432".into()]);
        // Not resolved yet: nothing reachable.
        assert!(!n.allows(&sa("127.0.0.1:5432")));
        let addrs = n.resolve("LOCALHOST.", 5432).await.unwrap();
        assert!(
            addrs
                .iter()
                .all(|a| a.port() == 5432 && a.ip().is_loopback()),
            "{addrs:?}"
        );
        assert!(addrs.iter().all(|a| n.allows(a)));
        // Port must match, and other names are denied without a lookup.
        assert!(
            n.resolve("localhost", 5433)
                .await
                .unwrap_err()
                .contains("not in capabilities.allow_net")
        );
        assert!(n.resolve("example.com", 5432).await.is_err());
        assert!(!n.allows(&sa("127.0.0.1:5433")));
    }

    #[tokio::test]
    async fn failed_lookup_is_an_error_without_last_good() {
        let n = NetAllow::new("t", &["no-such-host.invalid:5432".into()]);
        n.resolve_all().await; // logged, not fatal
        assert!(n.resolve("no-such-host.invalid", 5432).await.is_err());
        assert!(n.current().is_empty());
        // Negative cache: no new lookup inside FAIL_RETRY.
        let t = n.entries[0].state.lock().await.fetched;
        assert!(
            n.resolve("no-such-host.invalid", 5432)
                .await
                .unwrap_err()
                .contains("failing")
        );
        assert_eq!(n.entries[0].state.lock().await.fetched, t);
    }

    #[tokio::test]
    async fn cached_within_ttl() {
        let n = NetAllow::new("t", &["localhost:1".into()]);
        let a = n.resolve("localhost", 1).await.unwrap();
        let t = n.entries[0].state.lock().await.fetched;
        assert_eq!(n.resolve("localhost", 1).await.unwrap(), a);
        assert_eq!(
            n.entries[0].state.lock().await.fetched,
            t,
            "second call must hit the cache"
        );
    }
}
