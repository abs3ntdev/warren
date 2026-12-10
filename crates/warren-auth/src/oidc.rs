//! OpenID Connect login (authorization code + PKCE + JWKS verification via `ring`).
//!
//! Flow (browser navigation, no XHR):
//! 1. `GET /auth/oidc/start` creates `state`, `nonce` and a PKCE verifier, stores them in a
//!    signed, HttpOnly, SameSite=Lax cookie (`warren_oidc`, path `/api/v1/auth/oidc`, 10 min)
//!    and redirects to the provider's authorization endpoint (from discovery).
//! 2. `GET /auth/oidc/callback?code&state` checks `state` against the cookie (CSRF), exchanges
//!    the code with the PKCE verifier, validates the ID token (signature via the JWKS,
//!    issuer, audience, expiry, nonce), maps groups to a role, mints a normal warren session
//!    token and hands it over in a 2-minute HttpOnly cookie (`warren_handoff`), then redirects
//!    to `/?oidc=ok` (errors: `/?oidc_error=<code>`).
//! 3. The SPA calls `POST /auth/oidc/session`, which returns the session token from that
//!    cookie (and clears it). Only same-origin requests are accepted (`Origin` check plus
//!    SameSite=Lax), so another site cannot obtain it. From then on the SPA uses the session
//!    as a bearer like any other, so the API itself never authenticates by cookie (no CSRF
//!    surface on the API).

use std::fmt;
use std::path::Path;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;

use warren_config::{ApiRole, OidcConfig, OidcDefaultRole};

pub const FLOW_COOKIE: &str = "warren_oidc";
pub const HANDOFF_COOKIE: &str = "warren_handoff";
pub const COOKIE_PATH: &str = "/api/v1/auth/oidc";
const FLOW_TTL: u64 = 600;
pub const HANDOFF_TTL: u64 = 120;
/// Re-run discovery (and so refetch the JWKS) at most this often, or after a signature failure.
const DISCOVERY_TTL: Duration = Duration::from_secs(3600);
const MAX_OIDC_RESPONSE_BYTES: usize = 1 << 20;
const CLOCK_SKEW_SECS: i64 = 60;

/// Signed flow state kept in the `warren_oidc` cookie.
#[derive(Debug, Serialize, Deserialize)]
pub struct Flow {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub exp: u64,
}

#[derive(Clone)]
struct Discovered {
    /// Exact `issuer` value advertised by the provider metadata (verified against `cfg.issuer`).
    issuer: String,
    authorization_endpoint: reqwest::Url,
    token_endpoint: reqwest::Url,
    userinfo_endpoint: Option<reqwest::Url>,
    /// True when the provider advertises `client_secret_post` without `client_secret_basic`.
    token_auth_post: bool,
    jwks: Vec<Jwk>,
}

#[derive(Deserialize)]
struct ProviderMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    kty: String,
    #[serde(rename = "use", default)]
    key_use: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

pub struct Oidc {
    pub cfg: OidcConfig,
    secret: Option<String>,
    http: reqwest::Client,
    discovered: Mutex<Option<(Instant, Discovered)>>,
}

/// Why a login was refused (`code` goes to the UI as `?oidc_error=`).
#[derive(Debug, PartialEq, Eq)]
pub struct OidcError {
    pub code: &'static str,
    pub detail: String,
}

fn err(code: &'static str, detail: impl Into<String>) -> OidcError {
    OidcError {
        code,
        detail: detail.into(),
    }
}

/// Whether `username_claim` names an operator-configured custom claim rather than the mutable
/// default (`preferred_username`), `email` (which requires `email_verified == true`), or `sub`.
pub fn is_custom_username_claim(claim: &str) -> bool {
    !claim.is_empty() && claim != "preferred_username" && claim != "email" && claim != "sub"
}

/// Verified identity attributes extracted from an OIDC ID token for `allowed_users` matching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OidcIdentity<'a> {
    /// Immutable OIDC subject (`sub`).
    pub sub: &'a str,
    /// `email` claim, populated ONLY when `email_verified == Some(true)` in the ID token.
    pub verified_email: Option<&'a str>,
    /// Value of `cfg.username_claim`, populated ONLY when explicitly configured to a custom claim.
    pub custom_username: Option<&'a str>,
}

/// Authenticated OIDC user returned by [`Oidc::finish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcLogin {
    /// Display username for UI / session `Principal::user`.
    pub user: String,
    /// Immutable OIDC `sub` claim.
    pub sub: String,
    /// Verified email from the ID token (`email_verified == Some(true)`).
    pub verified_email: Option<String>,
    /// Explicitly configured custom `username_claim` `(claim_name, value)`.
    pub custom_claim: Option<(String, String)>,
    pub role: ApiRole,
}

/// Map groups to a role: admin group > read group > `default_role`. `None` = deny.
///
/// When `cfg.allowed_users` is non-empty, only immutable `sub`, a verified `email`
/// (`email_verified == true`), or an explicitly configured custom `username_claim` may match;
/// mutable `preferred_username` and unverified `email` are never accepted for authorization.
pub fn map_role(cfg: &OidcConfig, id: &OidcIdentity<'_>, groups: &[String]) -> Option<ApiRole> {
    if !cfg.allowed_users.is_empty() {
        let allowed = cfg.allowed_users.iter().any(|a| {
            a == id.sub
                || id.verified_email.is_some_and(|e| a == e)
                || (is_custom_username_claim(&cfg.username_claim)
                    && id.custom_username.is_some_and(|u| a == u))
        });
        if !allowed {
            return None;
        }
    }
    let has = |list: &[String]| groups.iter().any(|g| list.contains(g));
    if has(&cfg.admin_groups) {
        return Some(ApiRole::Admin);
    }
    if has(&cfg.read_groups) {
        return Some(ApiRole::Read);
    }
    match cfg.default_role {
        OidcDefaultRole::Deny => None,
        OidcDefaultRole::Read => Some(ApiRole::Read),
        OidcDefaultRole::Admin => Some(ApiRole::Admin),
    }
}

/// Reserved claims that must come exclusively from the verified ID token, never userinfo.
fn is_reserved_id_claim(key: &str) -> bool {
    matches!(
        key,
        "sub"
            | "email"
            | "email_verified"
            | "iss"
            | "aud"
            | "azp"
            | "exp"
            | "nbf"
            | "iat"
            | "nonce"
    )
}

fn evaluate_claims(
    cfg: &OidcConfig,
    id_claims: &serde_json::Map<String, Value>,
    userinfo: Option<&serde_json::Map<String, Value>>,
) -> Result<OidcLogin, OidcError> {
    let sub = id_claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err("invalid_id_token", "ID token missing sub claim"))?
        .to_string();
    let verified_email = (id_claims.get("email_verified").and_then(Value::as_bool) == Some(true))
        .then(|| {
            id_claims
                .get("email")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .flatten();

    let lookup_val = |k: &str| -> Option<&Value> {
        id_claims.get(k).or_else(|| {
            if is_reserved_id_claim(k) {
                None
            } else {
                userinfo.and_then(|u| u.get(k))
            }
        })
    };
    let pick = |k: &str| -> Option<String> {
        id_claims
            .get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if is_reserved_id_claim(k) {
                    None
                } else {
                    userinfo
                        .and_then(|u| u.get(k))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                }
            })
            .map(String::from)
    };

    let user = pick(&cfg.username_claim)
        .or_else(|| pick("preferred_username"))
        .or_else(|| pick("email"))
        .unwrap_or_else(|| sub.clone());
    let custom_claim = if is_custom_username_claim(&cfg.username_claim) {
        pick(&cfg.username_claim).map(|val| (cfg.username_claim.clone(), val))
    } else {
        None
    };
    let groups = groups_of(lookup_val(&cfg.groups_claim));
    let id = OidcIdentity {
        sub: &sub,
        verified_email: verified_email.as_deref(),
        custom_username: custom_claim.as_ref().map(|(_, v)| v.as_str()),
    };
    match map_role(cfg, &id, &groups) {
        Some(role) => {
            tracing::info!("oidc login: {user} ({}) as {role:?}", cfg.issuer);
            Ok(OidcLogin {
                user,
                sub,
                verified_email,
                custom_claim,
                role,
            })
        }
        None => {
            tracing::warn!("oidc login denied for {user} (sub={sub})");
            tracing::debug!("oidc login denied details: user={user} sub={sub} groups={groups:?}");
            Err(err("access_denied", "access denied"))
        }
    }
}

/// Group names from a claim that is a list of strings, a single string, or a list of
/// `{name}` objects.
pub fn groups_of(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|g| match g {
                Value::String(s) => Some(s.clone()),
                Value::Object(o) => o.get("name").and_then(Value::as_str).map(String::from),
                _ => None,
            })
            .collect(),
        Some(Value::String(s)) => s
            .split([',', ' '])
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        _ => vec![],
    }
}

/// `scheme://host[:port]` of a URL.
pub fn origin_of(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url).ok()?;
    Some(u.origin().ascii_serialization()).filter(|o| o != "null")
}

fn parse_http_url(raw: &str, code: &'static str, label: &str) -> Result<reqwest::Url, OidcError> {
    let u = reqwest::Url::parse(raw).map_err(|e| err(code, format!("{label}: {e}")))?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return Err(err(
            code,
            format!("{label}: expected http or https URL with host"),
        ));
    }
    Ok(u)
}

async fn read_capped_body(
    mut resp: reqwest::Response,
) -> Result<(reqwest::StatusCode, Vec<u8>), String> {
    let status = resp.status();
    if let Some(cl) = resp.content_length()
        && cl > MAX_OIDC_RESPONSE_BYTES as u64
    {
        return Err(format!(
            "OIDC response too large ({cl} bytes, max {MAX_OIDC_RESPONSE_BYTES})"
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if buf.len().saturating_add(chunk.len()) > MAX_OIDC_RESPONSE_BYTES {
            return Err(format!(
                "OIDC response exceeded {MAX_OIDC_RESPONSE_BYTES} bytes"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok((status, buf))
}

fn random_token() -> String {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).expect("OS RNG");
    B64_URL.encode(raw)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JwsAlg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    EdDsa,
}

impl JwsAlg {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "RS256" => Some(Self::Rs256),
            "RS384" => Some(Self::Rs384),
            "RS512" => Some(Self::Rs512),
            "PS256" => Some(Self::Ps256),
            "PS384" => Some(Self::Ps384),
            "PS512" => Some(Self::Ps512),
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            "EdDSA" => Some(Self::EdDsa),
            _ => None,
        }
    }

    fn kty(self) -> &'static str {
        match self {
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512 => {
                "RSA"
            }
            Self::Es256 | Self::Es384 => "EC",
            Self::EdDsa => "OKP",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum VerifyError {
    /// No key in the JWKS verified the signature; refreshing JWKS once may resolve key rotation.
    Signature(String),
    /// Malformed JWT, disallowed algorithm, or invalid OIDC claims; refreshing JWKS will not help.
    Invalid(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signature(s) | Self::Invalid(s) => f.write_str(s),
        }
    }
}

fn verify_jws_with_jwk(alg: JwsAlg, jwk: &Jwk, signing_input: &[u8], sig: &[u8]) -> bool {
    match alg {
        JwsAlg::Rs256
        | JwsAlg::Rs384
        | JwsAlg::Rs512
        | JwsAlg::Ps256
        | JwsAlg::Ps384
        | JwsAlg::Ps512 => {
            if jwk.kty != "RSA" {
                return false;
            }
            let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (B64_URL.decode(n_b64), B64_URL.decode(e_b64)) else {
                return false;
            };
            if n.is_empty() || e.is_empty() {
                return false;
            }
            let ring_alg: &ring::signature::RsaParameters = match alg {
                JwsAlg::Rs256 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                JwsAlg::Rs384 => &ring::signature::RSA_PKCS1_2048_8192_SHA384,
                JwsAlg::Rs512 => &ring::signature::RSA_PKCS1_2048_8192_SHA512,
                JwsAlg::Ps256 => &ring::signature::RSA_PSS_2048_8192_SHA256,
                JwsAlg::Ps384 => &ring::signature::RSA_PSS_2048_8192_SHA384,
                JwsAlg::Ps512 => &ring::signature::RSA_PSS_2048_8192_SHA512,
                _ => unreachable!(),
            };
            ring::signature::RsaPublicKeyComponents { n: &n, e: &e }
                .verify(ring_alg, signing_input, sig)
                .is_ok()
        }
        JwsAlg::Es256 | JwsAlg::Es384 => {
            if jwk.kty != "EC" {
                return false;
            }
            let (expected_crv, coord_len, ring_alg): (
                &str,
                usize,
                &dyn ring::signature::VerificationAlgorithm,
            ) = match alg {
                JwsAlg::Es256 => ("P-256", 32, &ring::signature::ECDSA_P256_SHA256_FIXED),
                JwsAlg::Es384 => ("P-384", 48, &ring::signature::ECDSA_P384_SHA384_FIXED),
                _ => unreachable!(),
            };
            if jwk.crv.as_deref() != Some(expected_crv) {
                return false;
            }
            let (Some(x_b64), Some(y_b64)) = (jwk.x.as_deref(), jwk.y.as_deref()) else {
                return false;
            };
            let (Ok(x), Ok(y)) = (B64_URL.decode(x_b64), B64_URL.decode(y_b64)) else {
                return false;
            };
            if x.is_empty() || y.is_empty() || x.len() > coord_len || y.len() > coord_len {
                return false;
            }
            let mut point = vec![0u8; 1 + 2 * coord_len];
            point[0] = 0x04;
            point[1 + coord_len - x.len()..1 + coord_len].copy_from_slice(&x);
            point[1 + 2 * coord_len - y.len()..].copy_from_slice(&y);
            ring::signature::UnparsedPublicKey::new(ring_alg, &point)
                .verify(signing_input, sig)
                .is_ok()
        }
        JwsAlg::EdDsa => {
            if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
                return false;
            }
            let Some(x_b64) = jwk.x.as_deref() else {
                return false;
            };
            let Ok(x) = B64_URL.decode(x_b64) else {
                return false;
            };
            if x.len() != 32 {
                return false;
            }
            ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &x)
                .verify(signing_input, sig)
                .is_ok()
        }
    }
}

fn claim_timestamp(v: &Value) -> Option<i64> {
    if let Some(i) = v.as_i64() {
        Some(i)
    } else if let Some(u) = v.as_u64() {
        i64::try_from(u).ok()
    } else if let Some(f) = v.as_f64() {
        if f.is_finite() && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
            Some(f.floor() as i64)
        } else {
            None
        }
    } else {
        None
    }
}

/// Verify an OIDC ID token's JWS signature against `jwks` and validate OIDC Core §3.1.3.7 claims.
fn verify_id_token(
    token: &str,
    jwks: &[Jwk],
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    now_unix: u64,
) -> Result<serde_json::Map<String, Value>, VerifyError> {
    let mut parts = token.split('.');
    let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(VerifyError::Invalid("ID token must have 3 segments".into()));
    };
    let signing_input = &token[..h_b64.len() + 1 + p_b64.len()];

    let header_bytes = B64_URL
        .decode(h_b64)
        .map_err(|e| VerifyError::Invalid(format!("invalid JWT header base64: {e}")))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| VerifyError::Invalid(format!("invalid JWT header JSON: {e}")))?;
    let alg = JwsAlg::parse(&header.alg)
        .ok_or_else(|| VerifyError::Invalid(format!("unsupported JWT alg: {}", header.alg)))?;

    let sig_bytes = B64_URL
        .decode(s_b64)
        .map_err(|e| VerifyError::Invalid(format!("invalid JWT signature base64: {e}")))?;
    let payload_bytes = B64_URL
        .decode(p_b64)
        .map_err(|e| VerifyError::Invalid(format!("invalid JWT payload base64: {e}")))?;

    let mut matched_key = false;
    let mut verified = false;
    for jwk in jwks {
        if jwk.key_use.as_deref().is_some_and(|u| u != "sig") {
            continue;
        }
        if jwk.alg.as_deref().is_some_and(|a| a != header.alg) {
            continue;
        }
        if jwk.kty != alg.kty() {
            continue;
        }
        if let Some(kid) = header.kid.as_deref()
            && jwk.kid.as_deref() != Some(kid)
        {
            continue;
        }
        matched_key = true;
        if verify_jws_with_jwk(alg, jwk, signing_input.as_bytes(), &sig_bytes) {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(VerifyError::Signature(if matched_key {
            "ID token signature verification failed".into()
        } else {
            "no matching signing key in JWKS".into()
        }));
    }

    let claims: serde_json::Map<String, Value> = serde_json::from_slice(&payload_bytes)
        .map_err(|e| VerifyError::Invalid(format!("invalid JWT payload JSON: {e}")))?;

    // OIDC Core §3.1.3.7: exact issuer match against the verified discovery issuer.
    match claims.get("iss").and_then(Value::as_str) {
        Some(iss) if iss == expected_issuer => {}
        Some(iss) => {
            return Err(VerifyError::Invalid(format!(
                "issuer mismatch: expected {expected_issuer}, got {iss}"
            )));
        }
        None => return Err(VerifyError::Invalid("ID token missing iss claim".into())),
    }

    // Subject must be a non-empty string.
    if claims
        .get("sub")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err(VerifyError::Invalid("ID token missing sub claim".into()));
    }

    // Audience (string or array of strings) must contain client_id; enforce azp rules.
    let auds: Vec<&str> = match claims.get("aud") {
        Some(Value::String(s)) if !s.is_empty() => vec![s.as_str()],
        Some(Value::Array(arr)) if !arr.is_empty() => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str().filter(|s| !s.is_empty()) else {
                    return Err(VerifyError::Invalid(
                        "ID token aud array must contain non-empty strings".into(),
                    ));
                };
                out.push(s);
            }
            out
        }
        _ => return Err(VerifyError::Invalid("ID token missing aud claim".into())),
    };
    if !auds.contains(&expected_client_id) {
        return Err(VerifyError::Invalid(
            "ID token aud does not contain client_id".into(),
        ));
    }
    if let Some(azp_val) = claims.get("azp") {
        if azp_val.as_str() != Some(expected_client_id) {
            return Err(VerifyError::Invalid(
                "ID token azp does not match client_id".into(),
            ));
        }
    } else if auds.len() > 1 {
        return Err(VerifyError::Invalid(
            "multi-audience ID token missing azp claim".into(),
        ));
    }

    // Expiry (required) and not-before (optional) with 60s clock skew.
    let now = i64::try_from(now_unix)
        .map_err(|_| VerifyError::Invalid("system clock overflow".into()))?;
    let exp = claims
        .get("exp")
        .and_then(claim_timestamp)
        .ok_or_else(|| VerifyError::Invalid("ID token missing valid exp claim".into()))?;
    if now > exp.saturating_add(CLOCK_SKEW_SECS) {
        return Err(VerifyError::Invalid("ID token has expired".into()));
    }
    if let Some(nbf_val) = claims.get("nbf") {
        let nbf = claim_timestamp(nbf_val)
            .ok_or_else(|| VerifyError::Invalid("ID token has invalid nbf claim".into()))?;
        if now.saturating_add(CLOCK_SKEW_SECS) < nbf {
            return Err(VerifyError::Invalid("ID token is not yet valid".into()));
        }
    }

    // Nonce (required) checked in constant time.
    let nonce = claims
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VerifyError::Invalid("ID token missing nonce claim".into()))?;
    if !crate::auth::ct_eq(&sha(expected_nonce), &sha(nonce)) {
        return Err(VerifyError::Invalid("ID token nonce mismatch".into()));
    }

    Ok(claims)
}

impl Oidc {
    pub fn new(cfg: &OidcConfig, base_dir: &Path) -> Option<Self> {
        let secret = match &cfg.client_secret {
            Some(s) => Some(crate::auth::read_secret(
                s,
                base_dir,
                "api.oidc.client_secret",
            )?),
            None => None,
        };
        let http = reqwest::Client::builder()
            // Never follow redirects (SSRF hygiene).
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .ok()?;
        Some(Self {
            cfg: cfg.clone(),
            secret,
            http,
            discovered: Mutex::new(None),
        })
    }

    pub fn display_name(&self) -> String {
        self.cfg
            .display_name
            .clone()
            .unwrap_or_else(|| "Pocket ID".into())
    }

    /// Origin the UI is served from (the redirect URL's origin).
    pub fn ui_origin(&self) -> Option<String> {
        origin_of(&self.cfg.redirect_url)
    }

    pub fn secure_cookies(&self) -> bool {
        reqwest::Url::parse(&self.cfg.redirect_url)
            .is_ok_and(|u| u.scheme().eq_ignore_ascii_case("https"))
    }

    /// Discovered metadata and JWKS, cached for [`DISCOVERY_TTL`]. `refresh` forces discovery
    /// (e.g. after a signature failure from a rotated key).
    async fn discovered(&self, refresh: bool) -> Result<Discovered, OidcError> {
        let mut g = self.discovered.lock().await;
        if !refresh && let Some((_, d)) = g.as_ref().filter(|(at, _)| at.elapsed() < DISCOVERY_TTL)
        {
            return Ok(d.clone());
        }

        let issuer_norm = self.cfg.issuer.trim_end_matches('/');
        let _ = parse_http_url(issuer_norm, "config", "issuer")?;
        let _ = parse_http_url(&self.cfg.redirect_url, "config", "redirect_url")?;

        let disc_url = parse_http_url(
            &format!("{issuer_norm}/.well-known/openid-configuration"),
            "config",
            "discovery_url",
        )?;
        let resp = self
            .http
            .get(disc_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| err("discovery", format!("metadata request failed: {e}")))?;
        let (status, body) = read_capped_body(resp)
            .await
            .map_err(|e| err("discovery", format!("reading metadata: {e}")))?;
        if !status.is_success() {
            return Err(err(
                "discovery",
                format!("metadata endpoint returned HTTP {status}"),
            ));
        }
        let meta: ProviderMetadata = serde_json::from_slice(&body)
            .map_err(|e| err("discovery", format!("invalid metadata JSON: {e}")))?;

        // OIDC Discovery §4.3: prevent issuer mix-up attacks.
        if meta.issuer.trim_end_matches('/') != issuer_norm {
            return Err(err(
                "discovery",
                format!(
                    "discovery issuer mismatch: expected {issuer_norm}, got {}",
                    meta.issuer
                ),
            ));
        }

        let authorization_endpoint = parse_http_url(
            &meta.authorization_endpoint,
            "discovery",
            "authorization_endpoint",
        )?;
        let token_endpoint = parse_http_url(&meta.token_endpoint, "discovery", "token_endpoint")?;
        let jwks_uri = parse_http_url(&meta.jwks_uri, "discovery", "jwks_uri")?;
        let userinfo_endpoint = meta
            .userinfo_endpoint
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|u| parse_http_url(u, "discovery", "userinfo_endpoint"))
            .transpose()?;

        let token_auth_post = meta
            .token_endpoint_auth_methods_supported
            .as_deref()
            .is_some_and(|methods| {
                methods.iter().any(|m| m == "client_secret_post")
                    && !methods.iter().any(|m| m == "client_secret_basic")
            });

        let jwks_resp = self
            .http
            .get(jwks_uri)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| err("discovery", format!("JWKS request failed: {e}")))?;
        let (jwks_status, jwks_body) = read_capped_body(jwks_resp)
            .await
            .map_err(|e| err("discovery", format!("reading JWKS: {e}")))?;
        if !jwks_status.is_success() {
            return Err(err(
                "discovery",
                format!("JWKS endpoint returned HTTP {jwks_status}"),
            ));
        }
        let jwk_set: JwkSet = serde_json::from_slice(&jwks_body)
            .map_err(|e| err("discovery", format!("invalid JWKS JSON: {e}")))?;

        let d = Discovered {
            issuer: meta.issuer,
            authorization_endpoint,
            token_endpoint,
            userinfo_endpoint,
            token_auth_post,
            jwks: jwk_set.keys,
        };
        *g = Some((Instant::now(), d.clone()));
        Ok(d)
    }

    async fn fetch_userinfo(
        &self,
        url: &reqwest::Url,
        access_token: &str,
        expected_sub: &str,
    ) -> Result<serde_json::Map<String, Value>, String> {
        let resp = self
            .http
            .get(url.clone())
            .bearer_auth(access_token)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        let (status, body) = read_capped_body(resp).await?;
        if !status.is_success() {
            return Err(format!("HTTP {status}"));
        }
        let obj: serde_json::Map<String, Value> =
            serde_json::from_slice(&body).map_err(|e| format!("invalid JSON: {e}"))?;
        // OIDC Core §5.3.4: userinfo sub must match ID token sub.
        if obj.get("sub").and_then(Value::as_str) != Some(expected_sub) {
            return Err("userinfo sub does not match ID token sub".into());
        }
        Ok(obj)
    }

    /// Authorization URL + the flow state to seal into the cookie.
    pub async fn start(&self) -> Result<(String, Flow), OidcError> {
        let d = self.discovered(false).await?;
        let state = random_token();
        let nonce = random_token();
        let verifier = random_token();
        let challenge = B64_URL.encode(sha(&verifier));

        let mut scopes = vec!["openid"];
        for s in &self.cfg.scopes {
            if !s.is_empty() && !scopes.contains(&s.as_str()) {
                scopes.push(s.as_str());
            }
        }
        let scope = scopes.join(" ");

        let mut url = d.authorization_endpoint;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.cfg.redirect_url)
            .append_pair("scope", &scope)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");

        let flow = Flow {
            state,
            nonce,
            verifier,
            exp: crate::auth::now_unix() + FLOW_TTL,
        };
        Ok((url.to_string(), flow))
    }

    /// Exchange `code`, validate the ID token, map the role.
    pub async fn finish(
        &self,
        flow: Flow,
        code: &str,
        state: &str,
    ) -> Result<OidcLogin, OidcError> {
        if flow.exp <= crate::auth::now_unix() {
            return Err(err("expired", "login took too long, try again"));
        }
        if !crate::auth::ct_eq(&sha(&flow.state), &sha(state)) {
            return Err(err("state_mismatch", "state does not match (CSRF check)"));
        }

        let mut d = self.discovered(false).await?;

        let (form_body, auth_header) = {
            let mut form = form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("code", code)
                .append_pair("redirect_uri", &self.cfg.redirect_url)
                .append_pair("code_verifier", &flow.verifier);

            let auth_header = match (self.secret.as_deref(), d.token_auth_post) {
                (Some(secret), false) => {
                    // RFC 6749 §2.3.1: form-urlencoded client_id and client_secret in HTTP Basic.
                    let enc_id: String =
                        form_urlencoded::byte_serialize(self.cfg.client_id.as_bytes()).collect();
                    let enc_secret: String =
                        form_urlencoded::byte_serialize(secret.as_bytes()).collect();
                    let basic = B64_STD.encode(format!("{enc_id}:{enc_secret}"));
                    Some(format!("Basic {basic}"))
                }
                (Some(secret), true) => {
                    form.append_pair("client_id", &self.cfg.client_id)
                        .append_pair("client_secret", secret);
                    None
                }
                (None, _) => {
                    form.append_pair("client_id", &self.cfg.client_id);
                    None
                }
            };
            (form.finish(), auth_header)
        };

        let mut req = self
            .http
            .post(d.token_endpoint.clone())
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(auth_header) = auth_header {
            req = req.header(reqwest::header::AUTHORIZATION, auth_header);
        }

        let resp = req
            .body(form_body)
            .send()
            .await
            .map_err(|e| err("token_exchange", format!("token request failed: {e}")))?;
        let (status, body) = read_capped_body(resp)
            .await
            .map_err(|e| err("token_exchange", format!("reading token response: {e}")))?;
        if !status.is_success() {
            let detail = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("error").and_then(Value::as_str).map(|e| {
                        match v.get("error_description").and_then(Value::as_str) {
                            Some(desc) => format!("HTTP {status}: {e}: {desc}"),
                            None => format!("HTTP {status}: {e}"),
                        }
                    })
                })
                .unwrap_or_else(|| format!("token endpoint returned HTTP {status}"));
            return Err(err("token_exchange", detail));
        }
        let tok: TokenResponse = serde_json::from_slice(&body)
            .map_err(|e| err("token_exchange", format!("invalid token JSON: {e}")))?;
        let id_token = tok
            .id_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| err("no_id_token", "provider returned no ID token"))?;

        let now = crate::auth::now_unix();
        let id_claims = match verify_id_token(
            id_token,
            &d.jwks,
            &d.issuer,
            &self.cfg.client_id,
            &flow.nonce,
            now,
        ) {
            Ok(cl) => cl,
            Err(VerifyError::Signature(e)) => {
                // Signing key may have rotated: rediscover once and retry.
                d = self.discovered(true).await?;
                verify_id_token(
                    id_token,
                    &d.jwks,
                    &d.issuer,
                    &self.cfg.client_id,
                    &flow.nonce,
                    now,
                )
                .map_err(|e2| err("invalid_id_token", format!("{e}; after JWKS refresh: {e2}")))?
            }
            Err(VerifyError::Invalid(e)) => return Err(err("invalid_id_token", e)),
        };

        // Groups not in the ID token: ask userinfo.
        let id_sub = id_claims
            .get("sub")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let userinfo = if !id_claims.contains_key(&self.cfg.groups_claim)
            && let Some(ui_url) = d.userinfo_endpoint.as_ref()
            && let Some(at) = tok.access_token.as_deref().filter(|s| !s.is_empty())
        {
            match self.fetch_userinfo(ui_url, at, id_sub).await {
                Ok(u) => Some(u),
                Err(e) => {
                    tracing::warn!("oidc userinfo: {e}");
                    None
                }
            }
        } else {
            None
        };

        evaluate_claims(&self.cfg, &id_claims, userinfo.as_ref())
    }
}

fn sha(s: &str) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(s.as_bytes()).into()
}

/// Value of cookie `name` in a `Cookie` header.
pub fn cookie<'a>(header: Option<&'a str>, name: &str) -> Option<&'a str> {
    header?
        .split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// `Set-Cookie` value (HttpOnly, SameSite=Lax, path-scoped; `Secure` behind https).
pub fn set_cookie(name: &str, value: &str, max_age: u64, secure: bool) -> String {
    format!(
        "{name}={value}; Path={COOKIE_PATH}; Max-Age={max_age}; HttpOnly; SameSite=Lax{}",
        if secure { "; Secure" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512,
        RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, RsaKeyPair,
    };

    /// Throwaway 2048-bit RSA PKCS#8 DER keypair generated solely for unit tests.
    const TEST_RSA_PKCS8_B64: &str = concat!(
        "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDKmPVbuptnU+NlTomIvrCraiIs",
        "Be4fPUnkd1muVdbYhM93NEpK7XfBgMlkkfSagQh4ayA0A9K7Axu/trzD7zkTwJtaEMbO4YU5/IbI",
        "MkESRRvye0MFzewuKDlED73Mr+RaQgR2YsAhn40PSz2Isuv7OaZKYL31G6kqrsuuJvKLSaWbrfox",
        "V7bRXEZRB9d7k9He33ilTmOltUmpxLxMabE2HSxoKCAmLrjEHruqTOLJFHH2YsJ+Q1/1d6rnfw7W",
        "GIq4ouoKNlYrCe4TRjOrYI3WMWjgc6Q5ojZbH1/bnlDS4GXBctuq2jHfuvQRcy24GRLHl/MSdXXl",
        "hLx8Ve/e/YqBAgMBAAECggEAANv6VlejLJPq0LS32q9odTdNGo2JqKn3MLup0AT+KZJd0PIyIz6D",
        "toc+6T7kAZNv0v++rqoozgFG0DScm/bRrtN1HTllMkoj7B6v8xGVaBgIg2oJFUWpmoWPOLYCbTNh",
        "X99mjzHZGOH03rIFN4JnlTYYpW26LrYPJxDiwChVSnQ8d4sekK5KhuGBQLckR4d68N7RHdgAMNLA",
        "JOQ5qMU87ddbRyGtpsIHM+g+ePgXAh9YCG1gLGMuBUmGL1vP0jog2LFivkwqSN9W2dQaSBNTCA/5",
        "Jttb1ZbR/QROlCZaCdFv1NzPpWyttPK0c04EBTunLej5kwbXG3urOOzbdmjAIQKBgQD9VigDveWk",
        "o5HXxfHF//hzFj/PCwps+8FnU8M2zwNViCCBuEP/MM1+zo9tdQPnh0jcWP8YWaAsfQCy5rs/wYZd",
        "OEzyrGSop9MLbYax3Pz9we/RItaf3WRLqP/0tAccTWPmuGE8ejmFJFoGrQmllaky6+2u8K8thEIB",
        "7NbTtF3hcQKBgQDMuj2Dg07MhKWwfmTz3Vjbc7AYWT0zzyuUt6/dF1mNhG0wMp2s0+RQN2VSzhwS",
        "xCJpKzBPrTE93KnQxUVKp3tY5kbu+3FMGwpY5AUAjxbjH6YglBDHf5FJt4M+/NRO5TpXWJoYoCIL",
        "jJWW9/Tlb9aMwU5/MtFo6bACl7ZDPZGyEQKBgQDriiBYIkYSRjaCPLtnEW/paQVYtfYyj/wo2rtF",
        "CUIbUx6OHUmzSae2P80gwswnhyPaIzDCbgo7ctmkfFwakg8gOwloE5rfKHJTTLkQQ9xA/wC/HLoa",
        "Fth6dB3OYVe/G8FHsaROe4FhZgQB8v5mIvkWrD7oCUWGd1J7wb2XRjqHMQKBgQCkLt/SLmXtYpu2",
        "NUckw2jVZavdewO4HvbmZ4FkH6uz8HXYZ19IEQ5SvnpFtAGTkzO9f+NYop6Q6/xL70ionDQxkUtl",
        "sMSlsjHUI9lXH2nNb7489kGWnFmZ8tAQnZZuRytIjUfXY+Spum7lCamertgzPXuESu7h4jdDfQOw",
        "XRoQ4QKBgHP9jW4/iCtUPIlTlXceUVjwKJmbGAyUQUrj6OyBDL+LBIW0bHOxp6dYe9G8oa2YED9+",
        "vrFPFFlnkIglv7nC0W/qEYe2Z0UzkrwIQMNaBK5kSxkqaoB6A8WzW/NRF5y2ZR0gU+guefdPbvII",
        "Qm66mqhS+1x48yC1Gk883N9d4Tr5"
    );

    fn cfg() -> OidcConfig {
        serde_json::from_value(serde_json::json!({
            "issuer": "https://idp.example", "client_id": "warren", "redirect_url": "https://warren.example/api/v1/auth/oidc/callback",
            "admin_groups": ["warren-admins"], "read_groups": ["warren-readers"]
        }))
        .unwrap()
    }

    fn make_id_claims(
        sub: &str,
        preferred_username: Option<&str>,
        email: Option<&str>,
        email_verified: Option<bool>,
        groups: &[&str],
        extra_kv: &[(&str, &str)],
    ) -> serde_json::Map<String, Value> {
        let now = crate::auth::now_unix();
        let mut obj = serde_json::json!({
            "iss": "https://idp.example",
            "sub": sub,
            "aud": ["warren"],
            "exp": now + 300,
            "iat": now,
            "groups": groups,
        });
        let m = obj.as_object_mut().unwrap();
        if let Some(u) = preferred_username {
            m.insert("preferred_username".into(), serde_json::json!(u));
        }
        if let Some(e) = email {
            m.insert("email".into(), serde_json::json!(e));
        }
        if let Some(ev) = email_verified {
            m.insert("email_verified".into(), serde_json::json!(ev));
        }
        for (k, v) in extra_kv {
            m.insert((*k).into(), serde_json::json!(v));
        }
        obj.as_object().unwrap().clone()
    }

    fn base_claims(now: u64) -> Value {
        serde_json::json!({
            "iss": "https://idp.example",
            "sub": "sub-1",
            "aud": "warren",
            "exp": now + 300,
            "iat": now,
            "nonce": "n-123",
        })
    }

    fn sign_compact(
        header: &Value,
        payload: &Value,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> String {
        let h = B64_URL.encode(serde_json::to_vec(header).unwrap());
        let p = B64_URL.encode(serde_json::to_vec(payload).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = sign(signing_input.as_bytes());
        format!("{signing_input}.{}", B64_URL.encode(sig))
    }

    fn make_ed25519(kid: &str) -> (Ed25519KeyPair, Jwk) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let jwk: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": kid,
            "x": B64_URL.encode(kp.public_key().as_ref()),
        }))
        .unwrap();
        (kp, jwk)
    }

    #[test]
    fn role_mapping() {
        let mut c = cfg();
        let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let id = |sub: &'static str| OidcIdentity {
            sub,
            verified_email: None,
            custom_username: None,
        };
        assert_eq!(
            map_role(&c, &id("s1"), &g(&["warren-admins", "x"])),
            Some(ApiRole::Admin)
        );
        assert_eq!(
            map_role(&c, &id("s1"), &g(&["warren-readers"])),
            Some(ApiRole::Read)
        );
        assert_eq!(
            map_role(&c, &id("s1"), &g(&["warren-readers", "warren-admins"])),
            Some(ApiRole::Admin)
        );
        assert_eq!(
            map_role(&c, &id("s1"), &g(&["other"])),
            None,
            "default deny"
        );
        c.default_role = OidcDefaultRole::Read;
        assert_eq!(map_role(&c, &id("s1"), &[]), Some(ApiRole::Read));
        c.allowed_users = vec!["bob@example.test".into(), "sub-7".into()];
        assert_eq!(
            map_role(&c, &id("s1"), &g(&["warren-admins"])),
            None,
            "not in allowed_users"
        );
        assert_eq!(
            map_role(
                &c,
                &OidcIdentity {
                    sub: "s1",
                    verified_email: Some("bob@example.test"),
                    custom_username: None,
                },
                &g(&["warren-admins"]),
            ),
            Some(ApiRole::Admin)
        );
        assert_eq!(map_role(&c, &id("sub-7"), &[]), Some(ApiRole::Read));
    }

    #[test]
    fn allowed_users_requires_immutable_or_verified_identity() {
        let mut c = cfg();
        c.allowed_users = vec![
            "sub-allow".into(),
            "alice@example.test".into(),
            "victim-handle".into(),
        ];

        // (a) Immutable `sub` matches `allowed_users`; display username stays cleanly populated.
        let claims = make_id_claims(
            "sub-allow",
            Some("display-alice"),
            Some("other@example.test"),
            Some(false),
            &["warren-admins"],
            &[],
        );
        let login = evaluate_claims(&c, &claims, None).unwrap();
        assert_eq!(login.user, "display-alice");
        assert_eq!(login.sub, "sub-allow");
        assert_eq!(login.verified_email, None);
        assert_eq!(login.role, ApiRole::Admin);

        // (b) Verified `email` (`email_verified: true`) matches `allowed_users`.
        let claims = make_id_claims(
            "sub-other",
            Some("alice-display"),
            Some("alice@example.test"),
            Some(true),
            &["warren-readers"],
            &[],
        );
        let login = evaluate_claims(&c, &claims, None).unwrap();
        assert_eq!(login.user, "alice-display");
        assert_eq!(login.verified_email.as_deref(), Some("alice@example.test"));
        assert_eq!(login.role, ApiRole::Read);

        // (c) Unverified `email` (`email_verified: false` or absent) is REJECTED, even if
        // userinfo tries to inject `email_verified: true` or a different `sub`.
        let forged_userinfo = serde_json::json!({
            "sub": "sub-allow",
            "email": "alice@example.test",
            "email_verified": true,
            "groups": ["warren-admins"],
        })
        .as_object()
        .unwrap()
        .clone();
        for ev in [Some(false), None] {
            let claims = make_id_claims(
                "sub-unverified",
                Some("someone"),
                Some("alice@example.test"),
                ev,
                &["warren-admins", "secret-idp-group"],
                &[],
            );
            let e = evaluate_claims(&c, &claims, Some(&forged_userinfo)).unwrap_err();
            assert_eq!(e.code, "access_denied");
            assert!(
                !e.detail.contains("secret-idp-group"),
                "client-facing error must not leak IdP group names: {}",
                e.detail
            );
        }

        // (d) Mutable `preferred_username` alone does NOT grant access when `allowed_users` is set.
        let claims = make_id_claims(
            "sub-attacker",
            Some("victim-handle"),
            Some("attacker@example.test"),
            Some(true),
            &["warren-admins"],
            &[],
        );
        assert_eq!(
            evaluate_claims(&c, &claims, None).unwrap_err().code,
            "access_denied"
        );

        // Explicit `username_claim: "email"` still requires `email_verified: true`.
        let mut c_email = c.clone();
        c_email.username_claim = "email".into();
        let claims = make_id_claims(
            "sub-unverified-2",
            None,
            Some("alice@example.test"),
            Some(false),
            &["warren-admins"],
            &[],
        );
        assert_eq!(
            evaluate_claims(&c_email, &claims, None).unwrap_err().code,
            "access_denied"
        );

        // Explicitly configured custom `username_claim` is allowed to match `allowed_users`.
        let mut c_custom = c.clone();
        c_custom.username_claim = "employee_id".into();
        c_custom.allowed_users = vec!["emp-42".into()];
        let claims = make_id_claims(
            "sub-emp",
            Some("mutable-name"),
            None,
            None,
            &["warren-admins"],
            &[("employee_id", "emp-42")],
        );
        let login = evaluate_claims(&c_custom, &claims, None).unwrap();
        assert_eq!(login.user, "emp-42");
        assert_eq!(
            login.custom_claim,
            Some(("employee_id".into(), "emp-42".into()))
        );
        assert_eq!(login.role, ApiRole::Admin);
    }

    #[test]
    fn group_claim_shapes_and_cookies() {
        use serde_json::json;
        assert_eq!(groups_of(Some(&json!(["a", "b"]))), ["a", "b"]);
        assert_eq!(groups_of(Some(&json!([{"name": "a"}, 3]))), ["a"]);
        assert_eq!(groups_of(Some(&json!("a b,c"))), ["a", "b", "c"]);
        assert!(groups_of(None).is_empty());
        assert_eq!(
            cookie(Some("x=1; warren_oidc=abc.def; y=2"), FLOW_COOKIE),
            Some("abc.def")
        );
        assert_eq!(cookie(Some("x=1"), FLOW_COOKIE), None);
        let c = set_cookie(FLOW_COOKIE, "v", 600, true);
        assert!(
            c.contains("HttpOnly")
                && c.contains("SameSite=Lax")
                && c.ends_with("; Secure")
                && c.contains("Path=/api/v1/auth/oidc"),
            "{c}"
        );
        assert_eq!(
            origin_of("https://warren.example/api/v1/auth/oidc/callback").as_deref(),
            Some("https://warren.example")
        );
        let mut c = cfg();
        c.redirect_url = "HTTPS://warren.example/api/v1/auth/oidc/callback".into();
        let o = Oidc::new(&c, Path::new(".")).unwrap();
        assert!(o.secure_cookies());
        c.redirect_url = "http://warren.example/api/v1/auth/oidc/callback".into();
        let o = Oidc::new(&c, Path::new(".")).unwrap();
        assert!(!o.secure_cookies());
    }

    #[test]
    fn verify_id_token_eddsa_es256_es384_rsa() {
        let rng = SystemRandom::new();
        let now = 1_700_000_000u64;
        let claims = base_claims(now);

        // EdDSA (Ed25519)
        let (ed_kp, ed_jwk) = make_ed25519("ed-1");
        let ed_tok = sign_compact(
            &serde_json::json!({"alg": "EdDSA", "typ": "JWT", "kid": "ed-1"}),
            &claims,
            |msg| ed_kp.sign(msg).as_ref().to_vec(),
        );
        let out = verify_id_token(
            &ed_tok,
            std::slice::from_ref(&ed_jwk),
            "https://idp.example",
            "warren",
            "n-123",
            now,
        )
        .unwrap();
        assert_eq!(out["sub"], "sub-1");

        // ES256 (P-256)
        let p256_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let p256_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, p256_pkcs8.as_ref(), &rng)
                .unwrap();
        let pub_bytes = p256_kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let p256_jwk: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "kid": "ec-256",
            "x": B64_URL.encode(&pub_bytes[1..33]),
            "y": B64_URL.encode(&pub_bytes[33..65]),
        }))
        .unwrap();
        let es256_tok = sign_compact(
            &serde_json::json!({"alg": "ES256", "kid": "ec-256"}),
            &claims,
            |msg| p256_kp.sign(&rng, msg).unwrap().as_ref().to_vec(),
        );
        verify_id_token(
            &es256_tok,
            std::slice::from_ref(&p256_jwk),
            "https://idp.example",
            "warren",
            "n-123",
            now,
        )
        .unwrap();

        // Overlong EC coordinate (> 32 bytes for P-256) must be rejected.
        let mut bad_ec_jwk = p256_jwk.clone();
        bad_ec_jwk.x = Some(B64_URL.encode([0u8; 33]));
        assert!(matches!(
            verify_id_token(
                &es256_tok,
                &[bad_ec_jwk],
                "https://idp.example",
                "warren",
                "n-123",
                now,
            ),
            Err(VerifyError::Signature(_))
        ));

        // ES384 (P-384)
        let p384_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let p384_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, p384_pkcs8.as_ref(), &rng)
                .unwrap();
        let pub_bytes = p384_kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 97);
        assert_eq!(pub_bytes[0], 0x04);
        let p384_jwk: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "EC",
            "crv": "P-384",
            "use": "sig",
            "kid": "ec-384",
            "x": B64_URL.encode(&pub_bytes[1..49]),
            "y": B64_URL.encode(&pub_bytes[49..97]),
        }))
        .unwrap();
        let es384_tok = sign_compact(
            &serde_json::json!({"alg": "ES384", "kid": "ec-384"}),
            &claims,
            |msg| p384_kp.sign(&rng, msg).unwrap().as_ref().to_vec(),
        );
        verify_id_token(
            &es384_tok,
            &[p384_jwk],
            "https://idp.example",
            "warren",
            "n-123",
            now,
        )
        .unwrap();

        // RSA: RS256, RS384, RS512, PS256, PS384, PS512
        let rsa_der = B64_STD.decode(TEST_RSA_PKCS8_B64).unwrap();
        let rsa_kp = RsaKeyPair::from_pkcs8(&rsa_der).unwrap();
        fn read_der_tlv(b: &[u8], tag: u8) -> (&[u8], &[u8]) {
            assert_eq!(b[0], tag);
            let (len, rest) = if b[1] & 0x80 == 0 {
                (b[1] as usize, &b[2..])
            } else {
                let n = (b[1] & 0x7f) as usize;
                let len = b[2..2 + n]
                    .iter()
                    .fold(0usize, |acc, &x| (acc << 8) | x as usize);
                (len, &b[2 + n..])
            };
            (&rest[..len], &rest[len..])
        }
        let (seq, _) = read_der_tlv(rsa_kp.public().as_ref(), 0x30);
        let (n_der, rest) = read_der_tlv(seq, 0x02);
        let (e_der, _) = read_der_tlv(rest, 0x02);
        let n = n_der.strip_prefix(&[0]).unwrap_or(n_der);
        let e = e_der.strip_prefix(&[0]).unwrap_or(e_der);
        let rsa_jwk: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "RSA",
            "use": "sig",
            "kid": "rsa-1",
            "n": B64_URL.encode(n),
            "e": B64_URL.encode(e),
        }))
        .unwrap();
        let rsa_algs: &[(&str, &dyn ring::signature::RsaEncoding)] = &[
            ("RS256", &RSA_PKCS1_SHA256),
            ("RS384", &RSA_PKCS1_SHA384),
            ("RS512", &RSA_PKCS1_SHA512),
            ("PS256", &RSA_PSS_SHA256),
            ("PS384", &RSA_PSS_SHA384),
            ("PS512", &RSA_PSS_SHA512),
        ];
        for &(alg_name, encoding) in rsa_algs {
            let tok = sign_compact(
                &serde_json::json!({"alg": alg_name, "kid": "rsa-1"}),
                &claims,
                |msg| {
                    let mut sig = vec![0u8; rsa_kp.public().modulus_len()];
                    rsa_kp.sign(encoding, &rng, msg, &mut sig).unwrap();
                    sig
                },
            );
            verify_id_token(
                &tok,
                std::slice::from_ref(&rsa_jwk),
                "https://idp.example",
                "warren",
                "n-123",
                now,
            )
            .unwrap_or_else(|e| panic!("{alg_name} should verify: {e}"));
        }
    }

    #[test]
    fn verify_id_token_rejects_bad_algs_signatures_and_claims() {
        let now = 1_700_000_000u64;
        let (kp, jwk) = make_ed25519("k1");
        let jwks = vec![jwk.clone()];
        let sign = |h: &Value, p: &Value| sign_compact(h, p, |msg| kp.sign(msg).as_ref().to_vec());
        let hdr = serde_json::json!({"alg": "EdDSA", "kid": "k1"});

        // Reject alg: none and HMAC algorithm confusion.
        for bad_alg in ["none", "HS256", "HS384", "HS512", "ES512", "unknown"] {
            let tok = sign_compact(
                &serde_json::json!({"alg": bad_alg, "kid": "k1"}),
                &base_claims(now),
                |_| vec![0u8; 32],
            );
            assert!(
                matches!(
                    verify_id_token(&tok, &jwks, "https://idp.example", "warren", "n-123", now),
                    Err(VerifyError::Invalid(_))
                ),
                "must reject alg={bad_alg}"
            );
        }

        // Tampered payload or signature fails verification.
        let valid_tok = sign(&hdr, &base_claims(now));
        let parts: Vec<&str> = valid_tok.split('.').collect();
        let mut tampered_claims = base_claims(now);
        tampered_claims["sub"] = serde_json::json!("admin");
        let tampered_payload = format!(
            "{}.{}.{}",
            parts[0],
            B64_URL.encode(serde_json::to_vec(&tampered_claims).unwrap()),
            parts[2]
        );
        assert!(matches!(
            verify_id_token(
                &tampered_payload,
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Signature(_))
        ));
        let mut bad_sig = B64_URL.decode(parts[2]).unwrap();
        bad_sig[0] ^= 0xff;
        let tampered_sig = format!("{}.{}.{}", parts[0], parts[1], B64_URL.encode(bad_sig));
        assert!(matches!(
            verify_id_token(
                &tampered_sig,
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Signature(_))
        ));

        // Wrong kid rejected; encryption-only key (`use: "enc"`) skipped.
        let wrong_kid_tok = sign(
            &serde_json::json!({"alg": "EdDSA", "kid": "other"}),
            &base_claims(now),
        );
        assert!(matches!(
            verify_id_token(
                &wrong_kid_tok,
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Signature(_))
        ));
        let mut enc_jwk = jwk;
        enc_jwk.key_use = Some("enc".into());
        assert!(matches!(
            verify_id_token(
                &valid_tok,
                &[enc_jwk],
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Signature(_))
        ));

        // Wrong iss (including unexpected trailing slash mismatch).
        for bad_iss in ["https://evil.example", "https://idp.example/"] {
            let mut c = base_claims(now);
            c["iss"] = serde_json::json!(bad_iss);
            let tok = sign(&hdr, &c);
            assert!(matches!(
                verify_id_token(&tok, &jwks, "https://idp.example", "warren", "n-123", now),
                Err(VerifyError::Invalid(_))
            ));
        }

        // Missing / wrong aud.
        let mut c = base_claims(now);
        c.as_object_mut().unwrap().remove("aud");
        assert!(matches!(
            verify_id_token(
                &sign(&hdr, &c),
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Invalid(_))
        ));
        let mut c = base_claims(now);
        c["aud"] = serde_json::json!(["other-client"]);
        assert!(matches!(
            verify_id_token(
                &sign(&hdr, &c),
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Invalid(_))
        ));

        // Multi-aud requires matching azp; any present azp must match client_id.
        let mut c = base_claims(now);
        c["aud"] = serde_json::json!(["warren", "other-client"]);
        assert!(matches!(
            verify_id_token(
                &sign(&hdr, &c),
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Invalid(_))
        ));
        c["azp"] = serde_json::json!("other-client");
        assert!(matches!(
            verify_id_token(
                &sign(&hdr, &c),
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Invalid(_))
        ));
        c["azp"] = serde_json::json!("warren");
        verify_id_token(
            &sign(&hdr, &c),
            &jwks,
            "https://idp.example",
            "warren",
            "n-123",
            now,
        )
        .unwrap();

        // Single-aud with wrong azp rejected.
        let mut c = base_claims(now);
        c["azp"] = serde_json::json!("other-client");
        assert!(matches!(
            verify_id_token(
                &sign(&hdr, &c),
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Invalid(_))
        ));

        // Expired exp (past 60s skew) rejected; within 60s skew accepted.
        let mut c = base_claims(now);
        c["exp"] = serde_json::json!(now - 61);
        assert!(matches!(
            verify_id_token(
                &sign(&hdr, &c),
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Invalid(_))
        ));
        c["exp"] = serde_json::json!(now - 60);
        verify_id_token(
            &sign(&hdr, &c),
            &jwks,
            "https://idp.example",
            "warren",
            "n-123",
            now,
        )
        .unwrap();

        // Future nbf (beyond 60s skew) rejected; within 60s skew accepted.
        let mut c = base_claims(now);
        c["nbf"] = serde_json::json!(now + 61);
        assert!(matches!(
            verify_id_token(
                &sign(&hdr, &c),
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Invalid(_))
        ));
        c["nbf"] = serde_json::json!(now + 60);
        verify_id_token(
            &sign(&hdr, &c),
            &jwks,
            "https://idp.example",
            "warren",
            "n-123",
            now,
        )
        .unwrap();

        // Wrong or missing nonce rejected.
        let mut c = base_claims(now);
        c["nonce"] = serde_json::json!("wrong");
        assert!(matches!(
            verify_id_token(
                &sign(&hdr, &c),
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Invalid(_))
        ));
        c.as_object_mut().unwrap().remove("nonce");
        assert!(matches!(
            verify_id_token(
                &sign(&hdr, &c),
                &jwks,
                "https://idp.example",
                "warren",
                "n-123",
                now
            ),
            Err(VerifyError::Invalid(_))
        ));
    }
}
