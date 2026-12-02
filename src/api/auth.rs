//! Bearer-token auth for the management API.
//!
//! Static tokens come from `api.tokens` (secret via `env` or `file`, never inline). A client
//! uses one directly as `Authorization: Bearer <token>`, or exchanges it at `POST /auth/login`
//! (`username` = token name, `password` = token) for a random session token that expires
//! after `api.session_ttl_secs`. Comparisons are constant time over SHA-256 digests.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::config::{ApiConfig, ApiRole};

/// Authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Principal {
    /// Token name from `api.tokens[].name`.
    pub user: String,
    pub role: ApiRole,
    /// Unix seconds; `None` for static tokens.
    pub expires_at: Option<u64>,
}

struct Static {
    name: String,
    role: ApiRole,
    digest: [u8; 32],
}

struct Session {
    principal: Principal,
    expires: Instant,
}

pub struct Auth {
    tokens: Vec<Static>,
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    ttl: Duration,
}

fn digest(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

/// Constant-time equality of two digests.
pub fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Auth {
    /// Resolve token secrets. Tokens whose secret is missing or empty are skipped with a
    /// warning (the token value itself is never logged).
    pub fn new(cfg: &ApiConfig, base_dir: &Path) -> Self {
        let mut tokens = vec![];
        for t in &cfg.tokens {
            let v = match (&t.secret.file, &t.secret.env) {
                (Some(f), _) => {
                    let p = if f.is_absolute() { f.clone() } else { base_dir.join(f) };
                    std::fs::read_to_string(&p).map_err(|e| tracing::warn!("api token {}: reading {}: {e}", t.name, p.display())).ok()
                }
                (None, Some(e)) => std::env::var(e).map_err(|_| tracing::warn!("api token {}: env {e} is not set", t.name)).ok(),
                (None, None) => None,
            };
            match v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
                Some(v) => tokens.push(Static { name: t.name.clone(), role: t.role, digest: digest(&v) }),
                None => tracing::warn!("api token {} has no value, ignored", t.name),
            }
        }
        Self { tokens, sessions: Mutex::default(), ttl: Duration::from_secs(cfg.session_ttl_secs.max(60)) }
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    fn static_match(&self, d: &[u8; 32]) -> Option<&Static> {
        // Check every token so timing does not reveal which one matched.
        let mut hit = None;
        for t in &self.tokens {
            if ct_eq(&t.digest, d) && hit.is_none() {
                hit = Some(t);
            }
        }
        hit
    }

    /// Principal for an `Authorization` header value.
    pub fn check(&self, header: Option<&str>) -> Option<Principal> {
        let tok = header?.strip_prefix("Bearer ").or_else(|| header?.strip_prefix("bearer "))?.trim();
        if tok.is_empty() {
            return None;
        }
        let d = digest(tok);
        if let Some(t) = self.static_match(&d) {
            return Some(Principal { user: t.name.clone(), role: t.role, expires_at: None });
        }
        let mut s = self.sessions.lock().unwrap();
        let now = Instant::now();
        s.retain(|_, v| v.expires > now);
        s.get(&d).map(|v| v.principal.clone())
    }

    /// Exchange `username` + static token for a session token.
    pub fn login(&self, username: &str, password: &str) -> Option<(String, Principal)> {
        let t = self.static_match(&digest(password)).filter(|t| t.name == username)?;
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).ok()?;
        let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let p = Principal { user: t.name.clone(), role: t.role, expires_at: Some(now_unix() + self.ttl.as_secs()) };
        self.sessions.lock().unwrap().insert(digest(&token), Session { principal: p.clone(), expires: Instant::now() + self.ttl });
        Some((token, p))
    }

    /// Revoke a session token (static tokens cannot be revoked here).
    pub fn logout(&self, header: Option<&str>) -> bool {
        let Some(tok) = header.and_then(|h| h.strip_prefix("Bearer ")) else { return false };
        self.sessions.lock().unwrap().remove(&digest(tok.trim())).is_some()
    }
}
