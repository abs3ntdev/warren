//! ACME (RFC 8555) DNS-01 certificates via Cloudflare, using `instant-acme`.
//!
//! Files under `state_dir/acme/`: `account.json` (ACME account credentials), `cert.pem`
//! (chain) and `key.pem` (0600). The Cloudflare API token is read from the environment variable
//! named by `cloudflare.api_token_env` at each issuance and is never logged or persisted.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::CertStore;

pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Certificate names (SANs), e.g. `["dns.example.com"]`. Wildcards (`*.example.com`) work with DNS-01.
    pub domains: Vec<String>,
    /// Account contact email (optional).
    #[serde(default)]
    pub email: Option<String>,
    /// ACME directory. Default: Let's Encrypt production. Staging:
    /// `https://acme-staging-v02.api.letsencrypt.org/directory`.
    #[serde(default = "default_directory")]
    pub directory_url: String,
    /// Renew when the certificate expires within this many days.
    #[serde(default = "default_renew")]
    pub renew_before_days: u64,
    /// Seconds to wait after creating the TXT records before asking the CA to validate.
    #[serde(default = "default_propagation")]
    pub propagation_secs: u64,
    pub cloudflare: CloudflareConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CloudflareConfig {
    /// Name of the environment variable holding a Cloudflare API token with `Zone.DNS:Edit`.
    /// The token itself never goes in the config and is never logged.
    pub api_token_env: String,
    /// Zone ID. If omitted it is looked up by walking the domain's parent names.
    #[serde(default)]
    pub zone_id: Option<String>,
    /// API base URL (override for testing).
    #[serde(default = "default_cf_api")]
    pub api_url: String,
}

fn default_directory() -> String {
    LETSENCRYPT.into()
}
fn default_renew() -> u64 {
    30
}
fn default_propagation() -> u64 {
    20
}
fn default_cf_api() -> String {
    "https://api.cloudflare.com/client/v4".into()
}

impl AcmeConfig {
    pub fn validate(&self) -> Result<()> {
        if self.domains.is_empty() {
            bail!("acme.domains must not be empty");
        }
        if self.cloudflare.api_token_env.is_empty() {
            bail!("acme.cloudflare.api_token_env must name an environment variable");
        }
        Ok(())
    }
}

fn files(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    (
        dir.join("account.json"),
        dir.join("cert.pem"),
        dir.join("key.pem"),
    )
}

/// Install a previously issued certificate from `dir`. `Ok(false)` if none stored.
pub fn load_existing(store: &CertStore, dir: &Path) -> Result<bool> {
    let (_, cert, key) = files(dir);
    if !cert.exists() || !key.exists() {
        return Ok(false);
    }
    store.install_pem(&std::fs::read(&cert)?, &std::fs::read(&key)?)?;
    Ok(true)
}

/// Whether a certificate expiring at `not_after` is due for renewal.
pub fn due(not_after: Option<SystemTime>, renew_before: Duration, now: SystemTime) -> bool {
    match not_after {
        None => true,
        Some(t) => t
            .duration_since(now)
            .map(|left| left <= renew_before)
            .unwrap_or(true),
    }
}

/// Background task: issue when missing, renew `renew_before_days` before expiry.
pub async fn renewer(
    cfg: AcmeConfig,
    dir: PathBuf,
    store: Arc<CertStore>,
    mut stop: watch::Receiver<bool>,
) {
    let renew_before = Duration::from_secs(cfg.renew_before_days * 86_400);
    let mut failures = 0u32;
    loop {
        let wait = if due(store.not_after(), renew_before, SystemTime::now()) {
            match issue(&cfg, &dir, &store, None).await {
                Ok(()) => {
                    failures = 0;
                    crate::alerts::resolved("acme:renew");
                    tracing::info!(domains = ?cfg.domains, "acme: certificate issued");
                    Duration::from_secs(12 * 3600)
                }
                Err(e) => {
                    failures += 1;
                    tracing::error!("acme: issuance failed: {e:#}");
                    crate::alerts::fire(
                        "acme:renew",
                        "ACME renewal failed",
                        format!("{e:#}"),
                        crate::alerts::Priority::High,
                    );
                    // 5 min, 10, 20, ... capped at 6 h.
                    Duration::from_secs((300u64 << failures.min(7)).min(6 * 3600))
                }
            }
        } else {
            // Re-check twice a day (cheap, survives clock jumps / suspend).
            Duration::from_secs(12 * 3600)
        };
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

/// Cloudflare DNS API client (TXT records only).
struct Cloudflare {
    http: reqwest::Client,
    api: String,
    token: String,
}

#[derive(Deserialize)]
struct CfResp<T> {
    success: bool,
    #[serde(default)]
    errors: serde_json::Value,
    result: Option<T>,
}

#[derive(Deserialize)]
struct CfId {
    id: String,
}

impl Cloudflare {
    fn new(cfg: &CloudflareConfig) -> Result<Self> {
        let token = std::env::var(&cfg.api_token_env).with_context(|| {
            format!(
                "environment variable {} (Cloudflare token) is not set",
                cfg.api_token_env
            )
        })?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            http,
            api: cfg.api_url.trim_end_matches('/').to_string(),
            token,
        })
    }

    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<T> {
        let r: CfResp<T> =
            serde_json::from_slice(&req.bearer_auth(&self.token).send().await?.bytes().await?)
                .context("cloudflare response")?;
        if !r.success {
            bail!("cloudflare api error: {}", r.errors);
        }
        r.result.context("cloudflare: empty result")
    }

    async fn zone_for(&self, name: &str) -> Result<String> {
        let mut n = name.trim_start_matches("*.");
        loop {
            let zones: Vec<CfId> = self
                .call(self.http.get(format!("{}/zones?name={n}", self.api)))
                .await?;
            if let Some(z) = zones.into_iter().next() {
                return Ok(z.id);
            }
            n = n
                .split_once('.')
                .map(|(_, rest)| rest)
                .filter(|r| r.contains('.'))
                .with_context(|| format!("no Cloudflare zone found for {name}"))?;
        }
    }

    async fn add_txt(&self, zone: &str, name: &str, value: &str) -> Result<String> {
        let body = serde_json::json!({"type": "TXT", "name": name, "content": value, "ttl": 60});
        let r: CfId = self
            .call(
                self.http
                    .post(format!("{}/zones/{zone}/dns_records", self.api))
                    .header("content-type", "application/json")
                    .body(body.to_string()),
            )
            .await?;
        Ok(r.id)
    }

    async fn delete(&self, zone: &str, id: &str) -> Result<()> {
        let _: serde_json::Value = self
            .call(
                self.http
                    .delete(format!("{}/zones/{zone}/dns_records/{id}", self.api)),
            )
            .await?;
        Ok(())
    }
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

async fn account(
    cfg: &AcmeConfig,
    dir: &Path,
    http: Option<Box<dyn instant_acme::HttpClient>>,
) -> Result<Account> {
    let (acct_file, _, _) = files(dir);
    let mut http = http;
    let mk = |http: &mut Option<Box<dyn instant_acme::HttpClient>>| -> Result<instant_acme::AccountBuilder> {
        Ok(match http.take() {
            Some(h) => Account::builder_with_http(h),
            None => Account::builder()?,
        })
    };
    if let Ok(text) = std::fs::read_to_string(&acct_file) {
        match serde_json::from_str::<instant_acme::AccountCredentials>(&text) {
            Ok(creds) => return Ok(mk(&mut http)?.from_credentials(creds).await?),
            Err(e) => tracing::warn!("acme: ignoring unreadable {}: {e}", acct_file.display()),
        }
    }
    let contact = cfg.email.as_ref().map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (acct, creds) = mk(&mut http)?
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            cfg.directory_url.clone(),
            None,
        )
        .await?;
    write_private(&acct_file, serde_json::to_string(&creds)?.as_bytes())?;
    Ok(acct)
}

/// Run one DNS-01 order and install + persist the result. `http` overrides the ACME HTTP client (tests).
pub async fn issue(
    cfg: &AcmeConfig,
    dir: &Path,
    store: &CertStore,
    http: Option<Box<dyn instant_acme::HttpClient>>,
) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let cf = Cloudflare::new(&cfg.cloudflare)?;
    let acct = account(cfg, dir, http).await.context("acme account")?;
    let ids: Vec<Identifier> = cfg
        .domains
        .iter()
        .map(|d| Identifier::Dns(d.clone()))
        .collect();
    let mut order = acct
        .new_order(&NewOrder::new(&ids))
        .await
        .context("new order")?;
    let mut created: Vec<(String, String)> = vec![];
    let result = async {
        {
            let mut auths = order.authorizations();
            while let Some(a) = auths.next().await {
                let mut a = a?;
                match a.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    s => bail!("authorization in state {s:?}"),
                }
                let ch = a
                    .challenge(ChallengeType::Dns01)
                    .context("CA offered no dns-01 challenge")?;
                let ident = ch.identifier().to_string();
                let base = ident.trim_start_matches("*.");
                let zone = match &cfg.cloudflare.zone_id {
                    Some(z) => z.clone(),
                    None => cf.zone_for(base).await?,
                };
                let rec = cf
                    .add_txt(
                        &zone,
                        &format!("_acme-challenge.{base}"),
                        &ch.key_authorization().dns_value(),
                    )
                    .await?;
                tracing::info!("acme: TXT _acme-challenge.{base} created");
                created.push((zone, rec));
            }
        }
        tokio::time::sleep(Duration::from_secs(cfg.propagation_secs)).await;
        let mut auths = order.authorizations();
        while let Some(a) = auths.next().await {
            let mut a = a?;
            if a.status != AuthorizationStatus::Pending {
                continue;
            }
            let mut ch = a
                .challenge(ChallengeType::Dns01)
                .context("dns-01 challenge vanished")?;
            ch.set_ready().await?;
        }
        let retry = RetryPolicy::new()
            .initial_delay(Duration::from_millis(if cfg.propagation_secs == 0 {
                10
            } else {
                1000
            }))
            .timeout(Duration::from_secs(300));
        let status = order.poll_ready(&retry).await?;
        if status != OrderStatus::Ready {
            bail!("order ended in state {status:?}");
        }
        let key_pem = order.finalize().await?;
        let chain = order.poll_certificate(&retry).await?;
        Ok((chain, key_pem))
    }
    .await;
    for (zone, id) in &created {
        if let Err(e) = cf.delete(zone, id).await {
            tracing::warn!("acme: TXT cleanup failed: {e:#}");
        }
    }
    let (chain, key_pem) = result?;
    store
        .install_pem(chain.as_bytes(), key_pem.as_bytes())
        .context("issued certificate unusable")?;
    let (_, cert, key) = files(dir);
    write_private(&key, key_pem.as_bytes())?;
    write_private(&cert, chain.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use std::sync::Mutex;

    #[test]
    fn renewal_window() {
        let now = SystemTime::now();
        let d30 = Duration::from_secs(30 * 86_400);
        assert!(due(None, d30, now));
        assert!(due(Some(now + Duration::from_secs(29 * 86_400)), d30, now));
        assert!(!due(Some(now + Duration::from_secs(31 * 86_400)), d30, now));
        assert!(due(Some(now - Duration::from_secs(1)), d30, now));
    }

    /// In-process ACME CA implementing the RFC 8555 happy path (signatures are not verified).
    #[derive(Clone)]
    struct MockCa(Arc<Mutex<CaState>>);
    struct CaState {
        ca: rcgen::Issuer<'static, rcgen::KeyPair>,
        domain: String,
        ready: bool,
        cert: Option<String>,
    }

    const BASE: &str = "https://acme.test";

    impl MockCa {
        fn new(domain: &str) -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca = rcgen::Issuer::new(p, key);
            Self(Arc::new(Mutex::new(CaState {
                ca,
                domain: domain.into(),
                ready: false,
                cert: None,
            })))
        }

        fn order_json(s: &CaState) -> serde_json::Value {
            let status = if s.cert.is_some() {
                "valid"
            } else if s.ready {
                "ready"
            } else {
                "pending"
            };
            serde_json::json!({
                "status": status,
                "identifiers": [{"type": "dns", "value": s.domain}],
                "authorizations": [format!("{BASE}/authz/1")],
                "finalize": format!("{BASE}/finalize/1"),
                "certificate": s.cert.as_ref().map(|_| format!("{BASE}/cert/1")),
            })
        }

        fn handle(
            &self,
            method: &http::Method,
            path: &str,
            body: &[u8],
        ) -> (u16, Option<String>, String) {
            let mut s = self.0.lock().unwrap();
            let payload = || -> serde_json::Value {
                let jws: serde_json::Value = serde_json::from_slice(body).unwrap();
                let p = jws["payload"].as_str().unwrap();
                if p.is_empty() {
                    serde_json::Value::Null
                } else {
                    serde_json::from_slice(&B64.decode(p).unwrap()).unwrap()
                }
            };
            let j = |v: serde_json::Value| v.to_string();
            match (method.as_str(), path) {
                ("GET", "/dir") => (
                    200,
                    None,
                    j(serde_json::json!({
                        "newNonce": format!("{BASE}/nonce"), "newAccount": format!("{BASE}/acct"), "newOrder": format!("{BASE}/order"),
                    })),
                ),
                ("HEAD", "/nonce") => (200, None, String::new()),
                ("POST", "/acct") => (
                    201,
                    Some(format!("{BASE}/acct/1")),
                    j(serde_json::json!({"status": "valid"})),
                ),
                ("POST", "/order") => (
                    201,
                    Some(format!("{BASE}/order/1")),
                    j(Self::order_json(&s)),
                ),
                ("POST", "/order/1") => (200, None, j(Self::order_json(&s))),
                ("POST", "/authz/1") => (
                    200,
                    None,
                    j(serde_json::json!({
                        "identifier": {"type": "dns", "value": s.domain},
                        "status": if s.ready { "valid" } else { "pending" },
                        "challenges": [{"type": "dns-01", "url": format!("{BASE}/chall/1"), "token": "tok", "status": "pending"}],
                    })),
                ),
                ("POST", "/chall/1") => {
                    s.ready = true;
                    (
                        200,
                        None,
                        j(
                            serde_json::json!({"type": "dns-01", "url": format!("{BASE}/chall/1"), "token": "tok", "status": "valid"}),
                        ),
                    )
                }
                ("POST", "/finalize/1") => {
                    let csr_b64 = payload()["csr"].as_str().unwrap().to_string();
                    let der = rustls::pki_types::CertificateSigningRequestDer::from(
                        B64.decode(csr_b64).unwrap(),
                    );
                    let csr = rcgen::CertificateSigningRequestParams::from_der(&der).unwrap();
                    let leaf = csr.signed_by(&s.ca).unwrap();
                    s.cert = Some(leaf.pem());
                    (200, None, j(Self::order_json(&s)))
                }
                ("POST", "/cert/1") => (200, None, s.cert.clone().unwrap()),
                _ => (404, None, "{}".into()),
            }
        }
    }

    impl instant_acme::HttpClient for MockCa {
        fn request(
            &self,
            req: http::Request<instant_acme::BodyWrapper<Bytes>>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<instant_acme::BytesResponse, instant_acme::Error>,
                    > + Send,
            >,
        > {
            let me = self.clone();
            Box::pin(async move {
                let (parts, body) = req.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                let path = parts.uri.path().to_string();
                let (status, loc, text) = me.handle(&parts.method, &path, &body);
                let mut b = http::Response::builder()
                    .status(status)
                    .header("Replay-Nonce", format!("n{}", rand_nonce()));
                b = b.header(
                    "Content-Type",
                    if path.starts_with("/cert") {
                        "application/pem-certificate-chain"
                    } else {
                        "application/json"
                    },
                );
                if let Some(l) = loc {
                    b = b.header("Location", l);
                }
                Ok(instant_acme::BytesResponse::from(
                    b.body(Full::new(Bytes::from(text))).unwrap(),
                ))
            })
        }
    }

    fn rand_nonce() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        N.fetch_add(1, Ordering::Relaxed)
    }

    /// Mock Cloudflare API: records TXT creates/deletes and checks the bearer token.
    async fn mock_cloudflare(token: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
        use hyper_util::rt::TokioIo;
        let log = Arc::new(Mutex::new(vec![]));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let lg = log.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let lg = lg.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| {
                            let lg = lg.clone();
                            async move {
                                let auth_ok = req
                                    .headers()
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    == Some(&format!("Bearer {token}"));
                                let (m, p, q) = (
                                    req.method().clone(),
                                    req.uri().path().to_string(),
                                    req.uri().query().unwrap_or("").to_string(),
                                );
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let out = if !auth_ok {
                                    serde_json::json!({"success": false, "errors": [{"message": "auth"}], "result": null})
                                } else if m == http::Method::GET && p == "/zones" {
                                    let r = if q == "name=example.test" {
                                        serde_json::json!([{"id": "zone1"}])
                                    } else {
                                        serde_json::json!([])
                                    };
                                    serde_json::json!({"success": true, "result": r})
                                } else if m == http::Method::POST {
                                    let v: serde_json::Value =
                                        serde_json::from_slice(&body).unwrap();
                                    lg.lock().unwrap().push(format!(
                                        "add {p} {} {}",
                                        v["name"].as_str().unwrap(),
                                        v["content"].as_str().unwrap().len()
                                    ));
                                    serde_json::json!({"success": true, "result": {"id": "rec1"}})
                                } else {
                                    lg.lock().unwrap().push(format!("{m} {p}"));
                                    serde_json::json!({"success": true, "result": {"id": "rec1"}})
                                };
                                Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                    Bytes::from(out.to_string()),
                                )))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc)
                        .await;
                });
            }
        });
        (format!("http://{addr}/"), log)
    }

    #[tokio::test]
    async fn dns01_issuance_against_mock_ca_and_cloudflare() {
        let (api, log) = mock_cloudflare("s3cret").await;
        let env = format!("WARREN_TEST_CF_TOKEN_{}", std::process::id());
        // SAFETY: test-unique variable name, set before any reader runs.
        unsafe { std::env::set_var(&env, "s3cret") };
        let cfg = AcmeConfig {
            domains: vec!["dns.example.test".into()],
            email: Some("ops@example.test".into()),
            directory_url: format!("{BASE}/dir"),
            renew_before_days: 30,
            propagation_secs: 0,
            cloudflare: CloudflareConfig {
                api_token_env: env,
                zone_id: None,
                api_url: api,
            },
        };
        let dir = std::env::temp_dir().join(format!("warren-acme-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = CertStore::default();
        issue(
            &cfg,
            &dir,
            &store,
            Some(Box::new(MockCa::new("dns.example.test"))),
        )
        .await
        .unwrap();
        assert!(store.is_loaded());
        assert!(!due(
            store.not_after(),
            Duration::from_secs(30 * 86_400),
            SystemTime::now()
        ));
        let log = log.lock().unwrap().clone();
        // zone lookup walked dns.example.test -> example.test, record created then removed.
        assert_eq!(
            log,
            vec![
                "add /zones/zone1/dns_records _acme-challenge.dns.example.test 43".to_string(),
                "DELETE /zones/zone1/dns_records/rec1".into()
            ]
        );
        // Persisted with private permissions, token not written anywhere.
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(dir.join("key.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        for f in ["account.json", "cert.pem", "key.pem"] {
            assert!(
                !std::fs::read_to_string(dir.join(f))
                    .unwrap()
                    .contains("s3cret")
            );
        }
        // Reload from disk into a fresh store.
        let fresh = CertStore::default();
        assert!(load_existing(&fresh, &dir).unwrap());
        assert_eq!(fresh.not_after(), store.not_after());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn missing_token_env_fails_without_leaking() {
        let cfg = AcmeConfig {
            domains: vec!["x.example.test".into()],
            email: None,
            directory_url: format!("{BASE}/dir"),
            renew_before_days: 30,
            propagation_secs: 0,
            cloudflare: CloudflareConfig {
                api_token_env: "WARREN_TEST_DEFINITELY_UNSET".into(),
                zone_id: Some("z".into()),
                api_url: "http://127.0.0.1:9".into(),
            },
        };
        let dir = std::env::temp_dir().join(format!("warren-acme-unset-{}", std::process::id()));
        let e = issue(
            &cfg,
            &dir,
            &CertStore::default(),
            Some(Box::new(MockCa::new("x.example.test"))),
        )
        .await
        .unwrap_err();
        assert!(format!("{e:#}").contains("WARREN_TEST_DEFINITELY_UNSET"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Real issuance against Let's Encrypt staging. Runs only with
    /// `WARREN_ACME_TEST_DOMAIN` + `WARREN_ACME_TEST_CF_TOKEN` set; otherwise prints SKIPPED.
    #[tokio::test]
    async fn staging_issuance_if_env() {
        let (Ok(domain), Ok(_)) = (
            std::env::var("WARREN_ACME_TEST_DOMAIN"),
            std::env::var("WARREN_ACME_TEST_CF_TOKEN"),
        ) else {
            eprintln!("SKIPPED: set WARREN_ACME_TEST_DOMAIN and WARREN_ACME_TEST_CF_TOKEN");
            return;
        };
        let cfg = AcmeConfig {
            domains: vec![domain],
            email: None,
            directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory".into(),
            renew_before_days: 30,
            propagation_secs: 30,
            cloudflare: CloudflareConfig {
                api_token_env: "WARREN_ACME_TEST_CF_TOKEN".into(),
                zone_id: None,
                api_url: default_cf_api(),
            },
        };
        let dir = std::env::temp_dir().join(format!("warren-acme-staging-{}", std::process::id()));
        let store = CertStore::default();
        issue(&cfg, &dir, &store, None).await.unwrap();
        assert!(store.is_loaded());
    }
}
