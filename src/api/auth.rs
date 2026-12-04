//! Authentication for the management API.
//!
//! Three kinds of credentials, all sent as `Authorization: Bearer <token>`:
//!
//! - **Static tokens** (`api.tokens`, secret via `env` or `file`): for automation, Grafana and
//!   peer sync. Unchanged: compared in constant time over SHA-256 digests, never expire.
//! - **Session tokens** from `POST /auth/login` (local `api.users` with argon2id hashes, or the
//!   legacy `username` = token name / `password` = token value exchange) and from the OIDC
//!   callback. They are stateless: `ws1.<payload>.<mac>` where the payload is base64url JSON
//!   `{u, r, m, exp, jti, pv?}` and the MAC is HMAC-SHA256 with a key derived (HKDF) from
//!   `api.session_secret`. Every node with the same secret accepts the same session, so the UI
//!   works through the VIP on either node. Without `session_secret` a random per-process key is
//!   used (sessions are node-local and end on restart, like before).
//! - Logout revokes the token's `jti` on this node and (best effort) on `cluster.peers`.
//!
//! Password sessions carry `pv` (a digest of the user's current hash): `warren user passwd` or
//! `remove` invalidates them. Token-exchange sessions die when the token is removed.
//!
//! Failed logins are rate limited per (client IP, username) by [`LoginLimiter`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::hmac;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{ApiConfig, ApiRole};
use crate::plugins::config::SecretSource;

/// How the caller authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// A static `api.tokens` bearer.
    Token,
    /// Session from a local user's password.
    Password,
    /// Session from the legacy token-name + token-value login.
    Exchange,
    /// Session from the OIDC callback.
    Oidc,
}

/// Authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Principal {
    /// User name (`api.users[].name`, OIDC user name) or token name (`api.tokens[].name`).
    pub user: String,
    pub role: ApiRole,
    /// Unix seconds; `None` for static tokens.
    pub expires_at: Option<u64>,
    pub method: AuthMethod,
}

struct Static {
    name: String,
    role: ApiRole,
    digest: [u8; 32],
}

struct User {
    name: String,
    role: ApiRole,
    hash: String,
    /// Short digest of `hash` bound into password sessions.
    pv: String,
}

/// Session payload (signed, not encrypted: it holds nothing secret).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Claims {
    u: String,
    r: ApiRole,
    m: AuthMethod,
    exp: u64,
    jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pv: Option<String>,
}

pub struct Auth {
    tokens: Vec<Static>,
    users: Vec<User>,
    keys: Keys,
    ttl: Duration,
    pub(crate) oidc: Option<std::sync::Arc<super::oidc::Oidc>>,
    pub(crate) max_failures: u32,
    pub(crate) lockout: Duration,
}

/// HMAC keys derived from the session secret.
pub(crate) struct Keys {
    session: hmac::Key,
    flow: hmac::Key,
    pub shared: bool,
}

fn digest(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

/// Constant-time equality of two digests.
pub fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn random_hex(n: usize) -> String {
    let mut raw = vec![0u8; n];
    getrandom::fill(&mut raw).expect("OS RNG");
    hex::encode(raw)
}

/// Read a `{file}` / `{env}` secret, trimmed. `None` (with a warning) when unset or empty.
pub(crate) fn read_secret(s: &SecretSource, base_dir: &Path, what: &str) -> Option<String> {
    let v = match (&s.file, &s.env) {
        (Some(f), _) => {
            let p = if f.is_absolute() {
                f.clone()
            } else {
                base_dir.join(f)
            };
            std::fs::read_to_string(&p)
                .map_err(|e| tracing::warn!("{what}: reading {}: {e}", p.display()))
                .ok()
        }
        (None, Some(e)) => std::env::var(e)
            .map_err(|_| tracing::warn!("{what}: env {e} is not set"))
            .ok(),
        (None, None) => None,
    };
    let v = v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if v.is_none() {
        tracing::warn!("{what} has no value");
    }
    v
}

impl Keys {
    fn derive(secret: &[u8], shared: bool) -> Self {
        let prk =
            ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"warren-session-v1").extract(secret);
        let k = |info: &'static [u8]| -> hmac::Key {
            prk.expand(&[info], hmac::HMAC_SHA256)
                .expect("hkdf length")
                .into()
        };
        Self {
            session: k(b"session"),
            flow: k(b"oidc-flow"),
            shared,
        }
    }

    /// Random per-process key, shared by every `Auth` rebuilt in this process (config reloads
    /// keep sessions alive).
    fn process() -> Self {
        static K: OnceLock<[u8; 32]> = OnceLock::new();
        let k = K.get_or_init(|| {
            let mut b = [0u8; 32];
            getrandom::fill(&mut b).expect("OS RNG");
            b
        });
        Self::derive(k, false)
    }

    /// `<b64 payload>.<b64 mac>` with the flow (OIDC cookie) or session key.
    pub fn seal(&self, flow: bool, payload: &[u8]) -> String {
        let p = B64.encode(payload);
        let tag = hmac::sign(if flow { &self.flow } else { &self.session }, p.as_bytes());
        format!("{p}.{}", B64.encode(tag.as_ref()))
    }

    pub fn open(&self, flow: bool, s: &str) -> Option<Vec<u8>> {
        let (p, t) = s.rsplit_once('.')?;
        let tag = B64.decode(t).ok()?;
        hmac::verify(
            if flow { &self.flow } else { &self.session },
            p.as_bytes(),
            &tag,
        )
        .ok()?;
        B64.decode(p).ok()
    }
}

/// Node-local revoked session ids (`jti` -> expiry), process-wide so reloads keep them.
fn revoked() -> &'static Mutex<HashMap<String, u64>> {
    static R: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    R.get_or_init(Mutex::default)
}

/// Argon2id (OWASP default parameters: m=19 MiB, t=2, p=1) PHC string for `password`.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("hashing: {e}"))?
        .to_string())
}

/// Verify `password` against a PHC string (any argon2 variant/params the string names).
pub fn verify_password(hash: &str, password: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

/// Hash compared against for unknown users so the response time does not reveal whether a
/// user exists.
fn dummy_hash() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| hash_password(&random_hex(16)).expect("argon2 hash"))
}

fn pv(hash: &str) -> String {
    hex::encode(&digest(hash)[..8])
}

impl Auth {
    /// Resolve token secrets and the session key. Tokens whose secret is missing or empty are
    /// skipped with a warning (the token value itself is never logged).
    pub fn new(cfg: &ApiConfig, base_dir: &Path) -> Self {
        let mut tokens = vec![];
        for t in &cfg.tokens {
            if let Some(v) = read_secret(&t.secret, base_dir, &format!("api token {}", t.name)) {
                tokens.push(Static {
                    name: t.name.clone(),
                    role: t.role,
                    digest: digest(&v),
                });
            }
        }
        let users = cfg
            .users
            .iter()
            .map(|u| User {
                name: u.name.clone(),
                role: u.role,
                hash: u.password_hash.clone(),
                pv: pv(&u.password_hash),
            })
            .collect();
        let keys = match cfg
            .session_secret
            .as_ref()
            .and_then(|s| read_secret(s, base_dir, "api.session_secret"))
        {
            Some(s) if s.len() >= 32 => Keys::derive(s.as_bytes(), true),
            Some(_) => {
                tracing::warn!(
                    "api.session_secret is shorter than 32 bytes, using a random node-local key"
                );
                Keys::process()
            }
            None => Keys::process(),
        };
        let oidc = cfg
            .oidc
            .as_ref()
            .and_then(|o| super::oidc::Oidc::new(o, base_dir).map(std::sync::Arc::new));
        Self {
            tokens,
            users,
            keys,
            ttl: Duration::from_secs(cfg.session_ttl_secs.max(60)),
            oidc,
            max_failures: cfg.login_max_failures.max(1),
            lockout: Duration::from_secs(cfg.login_lockout_secs.max(1)),
        }
    }

    /// No way to authenticate: the API stays disabled (`404`).
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty() && self.users.is_empty() && self.oidc.is_none()
    }

    pub fn has_users(&self) -> bool {
        !self.users.is_empty() || !self.tokens.is_empty()
    }

    pub(crate) fn keys(&self) -> &Keys {
        &self.keys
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
        let tok = bearer(header)?;
        let d = digest(tok);
        if let Some(t) = self.static_match(&d) {
            return Some(Principal {
                user: t.name.clone(),
                role: t.role,
                expires_at: None,
                method: AuthMethod::Token,
            });
        }
        let c = self.session_claims(tok)?;
        // Sessions derived from config credentials die with them.
        let role = match c.m {
            AuthMethod::Password => {
                let u = self.users.iter().find(|u| u.name == c.u)?;
                (c.pv.as_deref() == Some(u.pv.as_str())).then_some(u.role.min_with(c.r))?
            }
            AuthMethod::Exchange => self
                .tokens
                .iter()
                .find(|t| t.name == c.u)?
                .role
                .min_with(c.r),
            AuthMethod::Oidc | AuthMethod::Token => c.r,
        };
        Some(Principal {
            user: c.u,
            role,
            expires_at: Some(c.exp),
            method: c.m,
        })
    }

    fn session_claims(&self, tok: &str) -> Option<Claims> {
        let body = tok.strip_prefix("ws1.")?;
        let c: Claims = serde_json::from_slice(&self.keys.open(false, body)?).ok()?;
        let now = now_unix();
        if c.exp <= now {
            return None;
        }
        let mut r = revoked().lock().unwrap();
        r.retain(|_, exp| *exp > now);
        (!r.contains_key(&c.jti)).then_some(c)
    }

    /// Mint a signed session token.
    pub fn issue(&self, user: &str, role: ApiRole, method: AuthMethod) -> (String, Principal) {
        let exp = now_unix() + self.ttl.as_secs();
        let pv = (method == AuthMethod::Password)
            .then(|| {
                self.users
                    .iter()
                    .find(|u| u.name == user)
                    .map(|u| u.pv.clone())
            })
            .flatten();
        let c = Claims {
            u: user.into(),
            r: role,
            m: method,
            exp,
            jti: random_hex(16),
            pv,
        };
        let tok = format!(
            "ws1.{}",
            self.keys
                .seal(false, &serde_json::to_vec(&c).expect("claims serialize"))
        );
        (
            tok,
            Principal {
                user: user.into(),
                role,
                expires_at: Some(exp),
                method,
            },
        )
    }

    /// Check `username` + `password`: a local user (argon2id) or, for compatibility, a static
    /// token name + value. Blocking (argon2): call from `spawn_blocking`.
    pub fn verify_login(&self, username: &str, password: &str) -> Option<(ApiRole, AuthMethod)> {
        if let Some(u) = self.users.iter().find(|u| u.name == username) {
            return verify_password(&u.hash, password).then_some((u.role, AuthMethod::Password));
        }
        if let Some(t) = self
            .static_match(&digest(password))
            .filter(|t| t.name == username)
        {
            return Some((t.role, AuthMethod::Exchange));
        }
        // Same work for unknown users.
        let _ = verify_password(dummy_hash(), password);
        None
    }

    /// Revoke a session token on this node. Returns its `jti` (static tokens cannot be revoked).
    pub fn logout(&self, header: Option<&str>) -> bool {
        let Some(c) = bearer(header).and_then(|t| self.session_claims(t)) else {
            return false;
        };
        revoked().lock().unwrap().insert(c.jti, c.exp);
        true
    }
}

fn bearer(header: Option<&str>) -> Option<&str> {
    let h = header?;
    let t = h
        .strip_prefix("Bearer ")
        .or_else(|| h.strip_prefix("bearer "))?
        .trim();
    (!t.is_empty()).then_some(t)
}

trait RoleExt {
    fn min_with(self, o: ApiRole) -> ApiRole;
}
impl RoleExt for ApiRole {
    /// The lesser of two roles (a session never gains rights when config changes).
    fn min_with(self, o: ApiRole) -> ApiRole {
        if self == ApiRole::Admin && o == ApiRole::Admin {
            ApiRole::Admin
        } else {
            ApiRole::Read
        }
    }
}

// ---------------------------------------------------------------------------
// Login rate limiting

#[derive(Debug, Clone, Copy)]
struct Attempts {
    failures: u32,
    locked_until: Option<Instant>,
    last: Instant,
}

/// Failed-login tracker per (client IP, lowercased user name). After `max` failures every
/// further failure locks the key for `base * 2^(failures - max)` (capped at 1 h). A success
/// clears the key. Process-wide so config reloads do not reset it.
#[derive(Default)]
pub struct LoginLimiter {
    m: Mutex<HashMap<(Option<IpAddr>, String), Attempts>>,
}

const MAX_LOCK: Duration = Duration::from_secs(3600);
const MAX_KEYS: usize = 10_000;

impl LoginLimiter {
    pub fn global() -> &'static LoginLimiter {
        static L: OnceLock<LoginLimiter> = OnceLock::new();
        L.get_or_init(LoginLimiter::default)
    }

    fn key(ip: Option<IpAddr>, user: &str) -> (Option<IpAddr>, String) {
        (ip, user.to_lowercase().chars().take(128).collect())
    }

    /// `Err(retry_after)` while locked.
    pub fn check(&self, ip: Option<IpAddr>, user: &str, now: Instant) -> Result<(), Duration> {
        let m = self.m.lock().unwrap();
        match m.get(&Self::key(ip, user)).and_then(|a| a.locked_until) {
            Some(t) if t > now => Err(t - now),
            _ => Ok(()),
        }
    }

    /// Record a failure; returns the lockout now in force (if any).
    pub fn fail(
        &self,
        ip: Option<IpAddr>,
        user: &str,
        max: u32,
        base: Duration,
        now: Instant,
    ) -> Option<Duration> {
        let mut m = self.m.lock().unwrap();
        if m.len() >= MAX_KEYS {
            m.retain(|_, a| {
                now.saturating_duration_since(a.last) < MAX_LOCK
                    || a.locked_until.is_some_and(|t| t > now)
            });
            if m.len() >= MAX_KEYS {
                m.retain(|_, a| a.locked_until.is_some_and(|t| t > now));
            }
        }
        let a = m.entry(Self::key(ip, user)).or_insert(Attempts {
            failures: 0,
            locked_until: None,
            last: now,
        });
        // Old failures (idle > 1 h) start over.
        if now.saturating_duration_since(a.last) > MAX_LOCK {
            a.failures = 0;
        }
        a.failures = a.failures.saturating_add(1);
        a.last = now;
        if a.failures < max {
            return None;
        }
        let d = base
            .saturating_mul(1u32 << (a.failures - max).min(16))
            .min(MAX_LOCK);
        a.locked_until = Some(now + d);
        Some(d)
    }

    pub fn success(&self, ip: Option<IpAddr>, user: &str) {
        self.m.lock().unwrap().remove(&Self::key(ip, user));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ApiToken, ApiUser};

    fn cfg(users: Vec<ApiUser>) -> ApiConfig {
        // SAFETY: test-only env var.
        unsafe { std::env::set_var("WARREN_AUTH_UNIT_TOK", "static-token-value") };
        ApiConfig {
            users,
            tokens: vec![ApiToken {
                name: "bot".into(),
                role: ApiRole::Admin,
                secret: SecretSource {
                    env: Some("WARREN_AUTH_UNIT_TOK".into()),
                    file: None,
                },
            }],
            ..Default::default()
        }
    }

    #[test]
    fn argon2id_hash_and_verify() {
        let h = hash_password("correct horse").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{h}");
        assert!(verify_password(&h, "correct horse"));
        assert!(!verify_password(&h, "correct horsE"));
        assert!(!verify_password("not a phc", "x"));
        assert_ne!(h, hash_password("correct horse").unwrap(), "salted");
    }

    #[test]
    fn login_sessions_and_invalidation() {
        let h = hash_password("pw1").unwrap();
        let a = Auth::new(
            &cfg(vec![ApiUser {
                name: "alice".into(),
                role: ApiRole::Admin,
                password_hash: h.clone(),
            }]),
            Path::new("."),
        );
        assert_eq!(
            a.verify_login("alice", "pw1"),
            Some((ApiRole::Admin, AuthMethod::Password))
        );
        assert_eq!(a.verify_login("alice", "nope"), None);
        assert_eq!(a.verify_login("nobody", "pw1"), None);
        // Legacy exchange still works; static token still works directly.
        assert_eq!(
            a.verify_login("bot", "static-token-value"),
            Some((ApiRole::Admin, AuthMethod::Exchange))
        );
        assert_eq!(
            a.check(Some("Bearer static-token-value")).unwrap().method,
            AuthMethod::Token
        );

        let (tok, p) = a.issue("alice", ApiRole::Admin, AuthMethod::Password);
        assert!(tok.starts_with("ws1."));
        assert_eq!(a.check(Some(&format!("Bearer {tok}"))), Some(p.clone()));
        // Tampering breaks the MAC.
        let mut bad = tok.clone();
        bad.replace_range(5..6, if &tok[5..6] == "A" { "B" } else { "A" });
        assert_eq!(a.check(Some(&format!("Bearer {bad}"))), None);
        // A password change (new hash) invalidates existing sessions.
        let a2 = Auth::new(
            &cfg(vec![ApiUser {
                name: "alice".into(),
                role: ApiRole::Admin,
                password_hash: hash_password("pw2").unwrap(),
            }]),
            Path::new("."),
        );
        assert_eq!(a2.check(Some(&format!("Bearer {tok}"))), None);
        // A demoted user's session drops to read.
        let a3 = Auth::new(
            &cfg(vec![ApiUser {
                name: "alice".into(),
                role: ApiRole::Read,
                password_hash: h,
            }]),
            Path::new("."),
        );
        assert_eq!(
            a3.check(Some(&format!("Bearer {tok}"))).unwrap().role,
            ApiRole::Read
        );
        // Logout revokes.
        assert!(a.logout(Some(&format!("Bearer {tok}"))));
        assert_eq!(a.check(Some(&format!("Bearer {tok}"))), None);
        assert!(!a.logout(Some("Bearer static-token-value")));
    }

    #[test]
    fn shared_secret_sessions_cross_nodes() {
        let d = std::env::temp_dir().join(format!("warren-auth-unit-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("s.key"), "0123456789abcdef0123456789abcdef-shared\n").unwrap();
        let mut c = cfg(vec![]);
        c.session_secret = Some(SecretSource {
            file: Some("s.key".into()),
            env: None,
        });
        let (n1, n2) = (Auth::new(&c, &d), Auth::new(&c, &d));
        assert!(n1.keys.shared);
        let (tok, _) = n1.issue("pid-user", ApiRole::Read, AuthMethod::Oidc);
        assert_eq!(
            n2.check(Some(&format!("Bearer {tok}"))).unwrap().user,
            "pid-user"
        );
        // A node with another secret rejects it.
        std::fs::write(d.join("s.key"), "another-secret-another-secret-another").unwrap();
        assert_eq!(
            Auth::new(&c, &d).check(Some(&format!("Bearer {tok}"))),
            None
        );
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn lockout_backoff() {
        let l = LoginLimiter::default();
        let ip = Some("192.0.2.1".parse().unwrap());
        let t0 = Instant::now();
        let base = Duration::from_secs(30);
        for _ in 0..4 {
            assert_eq!(l.fail(ip, "Alice", 5, base, t0), None);
        }
        assert!(l.check(ip, "alice", t0).is_ok());
        assert_eq!(l.fail(ip, "alice", 5, base, t0), Some(base));
        assert_eq!(
            l.check(ip, "ALICE", t0 + Duration::from_secs(10)),
            Err(Duration::from_secs(20))
        );
        // Another IP or user is unaffected.
        assert!(
            l.check(Some("192.0.2.2".parse().unwrap()), "alice", t0)
                .is_ok()
        );
        assert!(l.check(ip, "bob", t0).is_ok());
        // Doubling per further failure, capped at 1 h.
        let t1 = t0 + Duration::from_secs(31);
        assert!(l.check(ip, "alice", t1).is_ok());
        assert_eq!(l.fail(ip, "alice", 5, base, t1), Some(base * 2));
        assert_eq!(l.fail(ip, "alice", 5, base, t1), Some(base * 4));
        for _ in 0..20 {
            l.fail(ip, "alice", 5, base, t1);
        }
        assert_eq!(l.check(ip, "alice", t1), Err(MAX_LOCK));
        l.success(ip, "alice");
        assert!(l.check(ip, "alice", t1).is_ok());
    }
}
