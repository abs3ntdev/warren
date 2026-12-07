//! OpenID Connect login (authorization code + PKCE, `openidconnect` crate).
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

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey,
    CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm, CoreProviderMetadata,
    CoreResponseType, CoreRevocableToken, CoreRevocationErrorResponse,
    CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AdditionalClaims, AuthenticationFlow, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    EmptyExtraTokenFields, EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest,
    HttpResponse, IdTokenFields, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope, StandardErrorResponse, StandardTokenResponse,
    TokenResponse, UserInfoClaims,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;

use crate::config::{ApiRole, OidcConfig, OidcDefaultRole};

/// Every claim, so the configured groups / user name claims can be read by name.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Extra {
    #[serde(flatten)]
    pub claims: serde_json::Map<String, Value>,
}
impl AdditionalClaims for Extra {}

type Fields = IdTokenFields<
    Extra,
    EmptyExtraTokenFields,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;
type Client = openidconnect::Client<
    Extra,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    StandardTokenResponse<Fields, CoreTokenType>,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

pub const FLOW_COOKIE: &str = "warren_oidc";
pub const HANDOFF_COOKIE: &str = "warren_handoff";
pub const COOKIE_PATH: &str = "/api/v1/auth/oidc";
const FLOW_TTL: u64 = 600;
pub const HANDOFF_TTL: u64 = 120;
/// Re-run discovery (and so refetch the JWKS) at most this often, or after a failure.
const DISCOVERY_TTL: Duration = Duration::from_secs(3600);

/// Signed flow state kept in the `warren_oidc` cookie.
#[derive(Debug, Serialize, Deserialize)]
pub struct Flow {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub exp: u64,
}

pub struct Oidc {
    pub cfg: OidcConfig,
    secret: Option<String>,
    http: reqwest::Client,
    client: Mutex<Option<(Instant, Client)>>,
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

/// Map groups to a role: admin group > read group > `default_role`. `None` = deny.
pub fn map_role(cfg: &OidcConfig, user: &str, sub: &str, groups: &[String]) -> Option<ApiRole> {
    if !cfg.allowed_users.is_empty() && !cfg.allowed_users.iter().any(|a| a == user || a == sub) {
        return None;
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
    let u = openidconnect::url::Url::parse(url).ok()?;
    Some(u.origin().ascii_serialization()).filter(|o| o != "null")
}

#[derive(Debug)]
pub struct HttpErr(String);
impl std::fmt::Display for HttpErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for HttpErr {}

const MAX_OIDC_RESPONSE_BYTES: usize = 1 << 20;

/// `openidconnect` HTTP client over reqwest (redirects disabled, 1 MiB response cap). A named
/// type with a boxed `Send` future, so the API router future stays `Send`.
struct Http(reqwest::Client);

type HttpFut<'c> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<HttpResponse, HttpErr>> + Send + 'c>>;

impl<'c> openidconnect::AsyncHttpClient<'c> for Http {
    type Error = HttpErr;
    type Future = HttpFut<'c>;

    fn call(&'c self, req: HttpRequest) -> Self::Future {
        let c = self.0.clone();
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let mut rb = c.request(parts.method, parts.uri.to_string()).body(body);
            for (k, v) in &parts.headers {
                rb = rb.header(k, v);
            }
            let mut r = rb.send().await.map_err(|e| HttpErr(e.to_string()))?;
            let mut out = http::Response::builder().status(r.status());
            for (k, v) in r.headers() {
                out = out.header(k, v);
            }
            if let Some(cl) = r.content_length()
                && cl > MAX_OIDC_RESPONSE_BYTES as u64
            {
                return Err(HttpErr(format!(
                    "OIDC response too large ({cl} bytes, max {MAX_OIDC_RESPONSE_BYTES})"
                )));
            }
            let mut buf = Vec::new();
            while let Some(chunk) = r.chunk().await.map_err(|e| HttpErr(e.to_string()))? {
                if buf.len().saturating_add(chunk.len()) > MAX_OIDC_RESPONSE_BYTES {
                    return Err(HttpErr(format!(
                        "OIDC response exceeded {MAX_OIDC_RESPONSE_BYTES} bytes"
                    )));
                }
                buf.extend_from_slice(&chunk);
            }
            out.body(buf).map_err(|e| HttpErr(e.to_string()))
        })
    }
}

impl Oidc {
    pub fn new(cfg: &OidcConfig, base_dir: &Path) -> Option<Self> {
        let secret = match &cfg.client_secret {
            Some(s) => Some(super::auth::read_secret(
                s,
                base_dir,
                "api.oidc.client_secret",
            )?),
            None => None,
        };
        let http = reqwest::Client::builder()
            // Never follow redirects (SSRF hygiene, as the openidconnect docs recommend).
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .ok()?;
        Some(Self {
            cfg: cfg.clone(),
            secret,
            http,
            client: Mutex::new(None),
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
        openidconnect::url::Url::parse(&self.cfg.redirect_url)
            .is_ok_and(|u| u.scheme().eq_ignore_ascii_case("https"))
    }

    /// Discovered client, cached for [`DISCOVERY_TTL`]. `refresh` forces discovery (e.g. after
    /// a signature failure from a rotated key).
    async fn client(&self, refresh: bool) -> Result<Client, OidcError> {
        let mut g = self.client.lock().await;
        if !refresh && let Some((_, c)) = g.as_ref().filter(|(at, _)| at.elapsed() < DISCOVERY_TTL)
        {
            return Ok(c.clone());
        }
        let issuer = IssuerUrl::new(self.cfg.issuer.trim_end_matches('/').to_string())
            .map_err(|e| err("config", format!("issuer: {e}")))?;
        let call = Http(self.http.clone());
        let meta = CoreProviderMetadata::discover_async(issuer, &call)
            .await
            .map_err(|e| err("discovery", format!("{e}: {}", source_chain(&e))))?;
        let redirect = RedirectUrl::new(self.cfg.redirect_url.clone())
            .map_err(|e| err("config", format!("redirect_url: {e}")))?;
        let c = Client::from_provider_metadata(
            meta,
            ClientId::new(self.cfg.client_id.clone()),
            self.secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(redirect);
        *g = Some((Instant::now(), c.clone()));
        Ok(c)
    }

    /// Authorization URL + the flow state to seal into the cookie.
    pub async fn start(&self) -> Result<(String, Flow), OidcError> {
        let c = self.client(false).await?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut req = c
            .authorize_url(
                AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge);
        for s in &self.cfg.scopes {
            req = req.add_scope(Scope::new(s.clone()));
        }
        let (url, state, nonce) = req.url();
        let flow = Flow {
            state: state.secret().clone(),
            nonce: nonce.secret().clone(),
            verifier: verifier.secret().clone(),
            exp: super::auth::now_unix() + FLOW_TTL,
        };
        Ok((url.to_string(), flow))
    }

    /// Exchange `code`, validate the ID token, map the role. Returns `(user, sub, role)`.
    pub async fn finish(
        &self,
        flow: Flow,
        code: &str,
        state: &str,
    ) -> Result<(String, String, ApiRole), OidcError> {
        if flow.exp <= super::auth::now_unix() {
            return Err(err("expired", "login took too long, try again"));
        }
        if !super::auth::ct_eq(&sha(&flow.state), &sha(state)) {
            return Err(err("state_mismatch", "state does not match (CSRF check)"));
        }
        let c = self.client(false).await?;
        let call = Http(self.http.clone());
        let tok = c
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .map_err(|e| err("config", e.to_string()))?
            .set_pkce_verifier(PkceCodeVerifier::new(flow.verifier.clone()))
            .request_async(&call)
            .await
            .map_err(|e| err("token_exchange", format!("{e}: {}", source_chain(&e))))?;
        let id = tok
            .id_token()
            .ok_or_else(|| err("no_id_token", "provider returned no ID token"))?;
        let nonce = Nonce::new(flow.nonce.clone());
        let claims = match id.claims(&c.id_token_verifier(), &nonce) {
            Ok(cl) => cl.clone(),
            Err(e) => {
                // Signing key may have rotated: rediscover once and retry.
                let c2 = self.client(true).await?;
                id.claims(&c2.id_token_verifier(), &nonce)
                    .map_err(|e2| {
                        err("invalid_id_token", format!("{e}; after JWKS refresh: {e2}"))
                    })?
                    .clone()
            }
        };
        let sub = claims.subject().to_string();
        let mut extra: HashMap<String, Value> = claims
            .additional_claims()
            .claims
            .clone()
            .into_iter()
            .collect();
        let mut std_claims = serde_json::to_value(&claims).unwrap_or_default();
        // Groups not in the ID token: ask userinfo.
        if !extra.contains_key(&self.cfg.groups_claim)
            && let Ok(req) = c.user_info(tok.access_token().clone(), Some(claims.subject().clone()))
        {
            let ui: Result<UserInfoClaims<Extra, CoreGenderClaim>, _> =
                req.request_async(&call).await;
            match ui {
                Ok(u) => {
                    extra.extend(u.additional_claims().claims.clone());
                    if let (Value::Object(m), Ok(Value::Object(u))) =
                        (&mut std_claims, serde_json::to_value(&u))
                    {
                        for (k, v) in u {
                            m.entry(k).or_insert(v);
                        }
                    }
                }
                Err(e) => tracing::warn!("oidc userinfo: {e}"),
            }
        }
        let pick = |k: &str| {
            extra
                .get(k)
                .or_else(|| std_claims.get(k))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        let user = pick(&self.cfg.username_claim)
            .or_else(|| pick("preferred_username"))
            .or_else(|| pick("email"))
            .unwrap_or_else(|| sub.clone());
        let groups = groups_of(
            extra
                .get(&self.cfg.groups_claim)
                .or_else(|| std_claims.get(&self.cfg.groups_claim)),
        );
        match map_role(&self.cfg, &user, &sub, &groups) {
            Some(r) => {
                tracing::info!("oidc login: {user} ({}) as {r:?}", self.cfg.issuer);
                Ok((user, sub, r))
            }
            None => {
                tracing::warn!("oidc login denied for {user} (groups {groups:?})");
                Err(err(
                    "access_denied",
                    format!("{user} is not allowed (groups: {})", groups.join(", ")),
                ))
            }
        }
    }
}

fn sha(s: &str) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(s.as_bytes()).into()
}

fn source_chain(e: &dyn std::error::Error) -> String {
    let mut out = vec![];
    let mut s = e.source();
    while let Some(x) = s {
        out.push(x.to_string());
        s = x.source();
    }
    out.join(": ")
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

    fn cfg() -> OidcConfig {
        serde_json::from_value(serde_json::json!({
            "issuer": "https://pocket.example", "client_id": "warren", "redirect_url": "https://warren.example/api/v1/auth/oidc/callback",
            "admin_groups": ["warren-admins"], "read_groups": ["warren-readers"]
        }))
        .unwrap()
    }

    #[test]
    fn role_mapping() {
        let mut c = cfg();
        let g = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            map_role(&c, "a", "s1", &g(&["warren-admins", "x"])),
            Some(ApiRole::Admin)
        );
        assert_eq!(
            map_role(&c, "a", "s1", &g(&["warren-readers"])),
            Some(ApiRole::Read)
        );
        assert_eq!(
            map_role(&c, "a", "s1", &g(&["warren-readers", "warren-admins"])),
            Some(ApiRole::Admin)
        );
        assert_eq!(
            map_role(&c, "a", "s1", &g(&["other"])),
            None,
            "default deny"
        );
        c.default_role = OidcDefaultRole::Read;
        assert_eq!(map_role(&c, "a", "s1", &[]), Some(ApiRole::Read));
        c.allowed_users = vec!["bob".into(), "sub-7".into()];
        assert_eq!(
            map_role(&c, "a", "s1", &g(&["warren-admins"])),
            None,
            "not in allowed_users"
        );
        assert_eq!(
            map_role(&c, "bob", "s1", &g(&["warren-admins"])),
            Some(ApiRole::Admin)
        );
        assert_eq!(map_role(&c, "x", "sub-7", &[]), Some(ApiRole::Read));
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
            origin_of("https://warren.asdf.cafe/api/v1/auth/oidc/callback").as_deref(),
            Some("https://warren.asdf.cafe")
        );
        let mut c = cfg();
        c.redirect_url = "HTTPS://warren.example/api/v1/auth/oidc/callback".into();
        let o = Oidc::new(&c, Path::new(".")).unwrap();
        assert!(o.secure_cookies());
        c.redirect_url = "http://warren.example/api/v1/auth/oidc/callback".into();
        let o = Oidc::new(&c, Path::new(".")).unwrap();
        assert!(!o.secure_cookies());
    }
}
