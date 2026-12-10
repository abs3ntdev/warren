//! OIDC login end to end against an in-test OpenID provider (discovery, JWKS, token endpoint
//! with PKCE S256 check, Ed25519-signed ID tokens). The test plays the browser: it follows the
//! `/auth/oidc/start` redirect, "logs in" at the mock provider (registers the code) and calls
//! the callback with the cookies warren set. Also: a second node with the same
//! `api.session_secret` accepts the session; local password login over HTTP.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use warren::config::Config;
use warren::server::Server;

mod common;

trait PipeJson {
    fn pipe_json(self) -> Value;
}
impl PipeJson for String {
    fn pipe_json(self) -> Value {
        serde_json::from_str(&self).unwrap_or_else(|e| panic!("{e}: {self}"))
    }
}
use common::tmpdir;

#[derive(Clone)]
struct Login {
    user: String,
    groups: Vec<String>,
    nonce: String,
    challenge: String,
}

struct SigningKey {
    kid: String,
    kp: Ed25519KeyPair,
}

impl SigningKey {
    fn jwk(&self) -> Value {
        json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": self.kid,
            "x": B64_URL.encode(self.kp.public_key().as_ref()),
        })
    }

    fn sign_jwt(&self, claims: &Value) -> String {
        let header = json!({
            "alg": "EdDSA",
            "typ": "JWT",
            "kid": self.kid,
        });
        let h = B64_URL.encode(serde_json::to_vec(&header).unwrap());
        let p = B64_URL.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = self.kp.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", B64_URL.encode(sig.as_ref()))
    }
}

struct Provider {
    issuer: String,
    key: SigningKey,
    /// Signs tokens with this key instead (not in the JWKS) when set.
    rogue: Option<SigningKey>,
    codes: HashMap<String, Login>,
    token_calls: usize,
}

fn ed25519(kid: &str) -> SigningKey {
    let rng = ring::rand::SystemRandom::new();
    let der = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
    SigningKey {
        kid: kid.into(),
        kp,
    }
}

fn form(body: &[u8]) -> HashMap<String, String> {
    form_urlencoded::parse(body).into_owned().collect()
}

fn s256(v: &str) -> String {
    use sha2::Digest;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(v.as_bytes()))
}

async fn provider() -> (String, Arc<Mutex<Provider>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", l.local_addr().unwrap());
    let p = Arc::new(Mutex::new(Provider {
        issuer: issuer.clone(),
        key: ed25519("k1"),
        rogue: None,
        codes: HashMap::new(),
        token_calls: 0,
    }));
    let st = p.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            let st = st.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let st = st.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes().to_vec())
                                .unwrap_or_default();
                            let (status, v) = handle(&st, &path, &body);
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(v.to_string())))
                                    .unwrap(),
                            )
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (issuer, p)
}

fn handle(st: &Mutex<Provider>, path: &str, body: &[u8]) -> (u16, Value) {
    let mut p = st.lock().unwrap();
    let iss = p.issuer.clone();
    match path {
        "/.well-known/openid-configuration" => (
            200,
            json!({
                "issuer": iss, "authorization_endpoint": format!("{iss}/authorize"), "token_endpoint": format!("{iss}/token"),
                "jwks_uri": format!("{iss}/jwks"), "userinfo_endpoint": format!("{iss}/userinfo"),
                "response_types_supported": ["code"], "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["EdDSA"], "code_challenge_methods_supported": ["S256"],
            }),
        ),
        "/jwks" => (200, json!({"keys": [p.key.jwk()]})),
        "/token" => {
            p.token_calls += 1;
            let f = form(body);
            if f.get("grant_type").map(String::as_str) != Some("authorization_code") {
                return (400, json!({"error": "unsupported_grant_type"}));
            }
            let Some(login) = f.get("code").and_then(|c| p.codes.remove(c)) else {
                return (400, json!({"error": "invalid_grant"}));
            };
            // PKCE: the verifier must hash to the challenge from the authorization request.
            if f.get("code_verifier").map(|v| s256(v)) != Some(login.challenge.clone()) {
                return (
                    400,
                    json!({"error": "invalid_grant", "error_description": "pkce"}),
                );
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let claims = json!({
                "iss": iss,
                "sub": format!("sub-{}", login.user),
                "aud": ["warren"],
                "exp": now + 300,
                "iat": now,
                "nonce": login.nonce,
                "preferred_username": login.user,
                "groups": login.groups,
            });
            let key = p.rogue.as_ref().unwrap_or(&p.key);
            let id = key.sign_jwt(&claims);
            (
                200,
                json!({"access_token": "at-1", "token_type": "Bearer", "expires_in": 300, "id_token": id}),
            )
        }
        _ => (404, json!({"error": "not_found"})),
    }
}

async fn start(
    tag: &str,
    issuer: &str,
    secret: &str,
    users: &str,
) -> (std::path::PathBuf, Arc<Server>, String) {
    let d = tmpdir(tag);
    std::fs::write(d.join("session.key"), secret).unwrap();
    std::fs::write(d.join("oidc.secret"), "client-secret-1\n").unwrap();
    let path = d.join("warren.jsonc");
    std::fs::write(
        &path,
        format!(
            r#"// oidc e2e
{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }},
  "api": {{
    "users": [{users}],
    "session_secret": {{ "file": "session.key" }},
    "oidc": {{
      "issuer": "{issuer}", "client_id": "warren", "client_secret": {{ "file": "oidc.secret" }},
      "redirect_url": "http://warren.test/api/v1/auth/oidc/callback",
      "admin_groups": ["warren-admins"], "read_groups": ["warren-readers"]
    }}
  }}
}}
"#,
            d = d.display()
        ),
    )
    .unwrap();
    let server = warren::server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap();
    let base = format!("http://{}/api/v1", server.http_addr.unwrap());
    (d, server, base)
}

fn cookies(r: &reqwest::Response) -> Vec<String> {
    r.headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

fn cookie_pair(set: &[String], name: &str) -> Option<String> {
    set.iter()
        .find(|c| c.starts_with(&format!("{name}=")))
        .map(|c| c.split(';').next().unwrap().to_string())
        .filter(|c| c.len() > name.len() + 1)
}

/// Run the browser side up to the callback. Returns the callback response.
async fn login_flow(
    c: &reqwest::Client,
    base: &str,
    p: &Arc<Mutex<Provider>>,
    user: &str,
    groups: &[&str],
    tamper_state: bool,
) -> reqwest::Response {
    let r = c
        .get(format!("{base}/auth/oidc/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 302);
    let set = cookies(&r);
    let flow = cookie_pair(&set, "warren_oidc").expect("flow cookie");
    assert!(
        set[0].contains("HttpOnly")
            && set[0].contains("SameSite=Lax")
            && set[0].contains("Path=/api/v1/auth/oidc"),
        "{set:?}"
    );
    let loc = reqwest::Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
    assert!(
        loc.as_str()
            .starts_with(&format!("{}/authorize?", p.lock().unwrap().issuer)),
        "{loc}"
    );
    let q: HashMap<String, String> = loc.query_pairs().into_owned().collect();
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(
        q["redirect_uri"],
        "http://warren.test/api/v1/auth/oidc/callback"
    );
    assert!(
        q["scope"].split(' ').any(|s| s == "openid") && q["scope"].contains("groups"),
        "{q:?}"
    );
    let code = format!("code-{user}-{}", q["state"].len());
    p.lock().unwrap().codes.insert(
        code.clone(),
        Login {
            user: user.into(),
            groups: groups.iter().map(|s| s.to_string()).collect(),
            nonce: q["nonce"].clone(),
            challenge: q["code_challenge"].clone(),
        },
    );
    let state = if tamper_state {
        "forged".to_string()
    } else {
        q["state"].clone()
    };
    c.get(format!(
        "{base}/auth/oidc/callback?code={code}&state={state}"
    ))
    .header("cookie", flow)
    .send()
    .await
    .unwrap()
}

fn location(r: &reqwest::Response) -> String {
    r.headers()["location"].to_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn oidc_login_against_mock_issuer() {
    let (issuer, p) = provider().await;
    let secret = "shared-session-secret-0123456789abcdef";
    let hash = warren::api::auth::hash_password("hunter2hunter2").unwrap();
    let (d1, n1, base1) = start(
        "oidc1",
        &issuer,
        secret,
        &format!(r#"{{ "name": "alice", "role": "admin", "password_hash": "{hash}" }}"#),
    )
    .await;
    let (d2, n2, base2) = start("oidc2", &issuer, secret, "").await;
    let c = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Public login options.
    let v: Value = c
        .get(format!("{base1}/auth/config"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .pipe_json();
    assert_eq!(v["oidc"]["name"], "Pocket ID");
    assert_eq!(v["oidc"]["start"], "/api/v1/auth/oidc/start");
    assert_eq!(
        (v["password"].as_bool(), v["shared_sessions"].as_bool()),
        (Some(true), Some(true))
    );

    // Happy path: admin group -> admin session.
    let r = login_flow(&c, &base1, &p, "bob", &["warren-admins"], false).await;
    assert_eq!(r.status(), 302);
    assert_eq!(location(&r), "/?oidc=ok");
    let hand = cookie_pair(&cookies(&r), "warren_handoff").expect("handoff cookie");
    // Cross-origin pickup is refused (CSRF).
    let x = c
        .post(format!("{base1}/auth/oidc/session"))
        .header("cookie", &hand)
        .header("origin", "http://evil.test")
        .send()
        .await
        .unwrap();
    assert_eq!(x.status(), 403);
    let s = c
        .post(format!("{base1}/auth/oidc/session"))
        .header("cookie", &hand)
        .header("origin", "http://warren.test")
        .send()
        .await
        .unwrap();
    assert_eq!(s.status(), 200);
    assert!(
        cookies(&s)
            .iter()
            .any(|c| c.starts_with("warren_handoff=;") && c.contains("Max-Age=0")),
        "handoff cookie cleared"
    );
    let s: Value = s.text().await.unwrap().pipe_json();
    assert_eq!(
        (s["user"].as_str(), s["role"].as_str(), s["method"].as_str()),
        (Some("bob"), Some("admin"), Some("oidc"))
    );
    let tok = s["token"].as_str().unwrap().to_string();
    let me: Value = c
        .get(format!("{base1}/auth/me"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .pipe_json();
    assert_eq!(
        (me["user"].as_str(), me["role"].as_str()),
        (Some("bob"), Some("admin"))
    );
    assert_eq!(
        c.post(format!("{base1}/cache/flush"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // The other node (same session_secret) accepts the session: works through the VIP.
    let me2: Value = c
        .get(format!("{base2}/auth/me"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .pipe_json();
    assert_eq!(me2["user"], "bob");
    // No handoff cookie -> 401 (with matching Origin).
    assert_eq!(
        c.post(format!("{base1}/auth/oidc/session"))
            .header("origin", "http://warren.test")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Read group -> read role.
    let r = login_flow(&c, &base1, &p, "carol", &["warren-readers"], false).await;
    let hand = cookie_pair(&cookies(&r), "warren_handoff").unwrap();
    // Missing Origin header -> 403.
    assert_eq!(
        c.post(format!("{base1}/auth/oidc/session"))
            .header("cookie", &hand)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let s: Value = c
        .post(format!("{base1}/auth/oidc/session"))
        .header("cookie", &hand)
        .header("origin", "http://warren.test")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .pipe_json();
    assert_eq!(s["role"], "read");
    assert_eq!(
        c.post(format!("{base1}/cache/flush"))
            .bearer_auth(s["token"].as_str().unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // No matching group, default deny.
    let r = login_flow(&c, &base1, &p, "mallory", &["other"], false).await;
    assert_eq!(location(&r), "/?oidc_error=access_denied");
    assert!(cookie_pair(&cookies(&r), "warren_handoff").is_none());

    // Forged state: refused before the token endpoint is called.
    let calls = p.lock().unwrap().token_calls;
    let r = login_flow(&c, &base1, &p, "bob", &["warren-admins"], true).await;
    assert_eq!(location(&r), "/?oidc_error=state_mismatch");
    assert_eq!(p.lock().unwrap().token_calls, calls);
    // Callback without the flow cookie.
    let r = c
        .get(format!("{base1}/auth/oidc/callback?code=x&state=y"))
        .send()
        .await
        .unwrap();
    assert_eq!(location(&r), "/?oidc_error=state_mismatch");
    // Provider-reported error.
    let r = c
        .get(format!("{base1}/auth/oidc/callback?error=access_denied"))
        .send()
        .await
        .unwrap();
    assert_eq!(location(&r), "/?oidc_error=access_denied");

    // ID token signed by a key that is not in the JWKS -> rejected (after one JWKS refresh).
    p.lock().unwrap().rogue = Some(ed25519("k1"));
    let r = login_flow(&c, &base1, &p, "bob", &["warren-admins"], false).await;
    assert_eq!(location(&r), "/?oidc_error=invalid_id_token");
    p.lock().unwrap().rogue = None;

    // Key rotation: provider switches to a new signing key in JWKS; cached JWKS fails once,
    // triggers a single discovery+JWKS refresh, and login succeeds on the retry.
    p.lock().unwrap().key = ed25519("k2");
    let r = login_flow(&c, &base1, &p, "bob", &["warren-admins"], false).await;
    assert_eq!(r.status(), 302);
    assert_eq!(location(&r), "/?oidc=ok");
    assert!(cookie_pair(&cookies(&r), "warren_handoff").is_some());

    // Wrong nonce (replayed / injected token) -> rejected.
    let r = c
        .get(format!("{base1}/auth/oidc/start"))
        .send()
        .await
        .unwrap();
    let flow = cookie_pair(&cookies(&r), "warren_oidc").unwrap();
    let loc = reqwest::Url::parse(&location(&r)).unwrap();
    let q: HashMap<String, String> = loc.query_pairs().into_owned().collect();
    p.lock().unwrap().codes.insert(
        "c-nonce".into(),
        Login {
            user: "bob".into(),
            groups: vec!["warren-admins".into()],
            nonce: "other-nonce".into(),
            challenge: q["code_challenge"].clone(),
        },
    );
    let r = c
        .get(format!(
            "{base1}/auth/oidc/callback?code=c-nonce&state={}",
            q["state"]
        ))
        .header("cookie", &flow)
        .send()
        .await
        .unwrap();
    assert_eq!(location(&r), "/?oidc_error=invalid_id_token");

    // Wrong PKCE verifier: a code registered under another challenge fails at the token endpoint.
    let r = c
        .get(format!("{base1}/auth/oidc/start"))
        .send()
        .await
        .unwrap();
    let flow = cookie_pair(&cookies(&r), "warren_oidc").unwrap();
    let q: HashMap<String, String> = reqwest::Url::parse(&location(&r))
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    p.lock().unwrap().codes.insert(
        "c-pkce".into(),
        Login {
            user: "bob".into(),
            groups: vec!["warren-admins".into()],
            nonce: q["nonce"].clone(),
            challenge: s256("attacker"),
        },
    );
    let r = c
        .get(format!(
            "{base1}/auth/oidc/callback?code=c-pkce&state={}",
            q["state"]
        ))
        .header("cookie", &flow)
        .send()
        .await
        .unwrap();
    assert_eq!(location(&r), "/?oidc_error=token_exchange");

    // Local password login over HTTP; session valid on node 2 only for OIDC/shared users:
    // alice exists on node 1 only, so node 2 refuses her password session.
    let r = c
        .post(format!("{base1}/auth/login"))
        .header("content-type", "application/json")
        .body(json!({"username": "alice", "password": "hunter2hunter2"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.text().await.unwrap().pipe_json();
    assert_eq!(
        (v["role"].as_str(), v["method"].as_str()),
        (Some("admin"), Some("password"))
    );
    let at = v["token"].as_str().unwrap();
    assert_eq!(
        c.get(format!("{base1}/auth/me"))
            .bearer_auth(at)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        c.get(format!("{base2}/auth/me"))
            .bearer_auth(at)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    // Logout revokes on this node.
    assert_eq!(
        c.post(format!("{base1}/auth/logout"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        c.get(format!("{base1}/auth/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    n1.shutdown().await;
    n2.shutdown().await;
    std::fs::remove_dir_all(d1).ok();
    std::fs::remove_dir_all(d2).ok();
}
