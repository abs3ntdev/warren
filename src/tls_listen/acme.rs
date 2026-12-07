//! ACME (RFC 8555) DNS-01 certificates via Cloudflare, using `instant-acme`.
//!
//! Files under `state_dir/acme/`: `account.json` (ACME account credentials), `cert.pem`
//! (chain) and `key.pem` (0600). The Cloudflare API token is read from the environment variable
//! named by `cloudflare.api_token_env` at each issuance and is never logged or persisted.

use std::collections::BTreeSet;
use std::future::Future;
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

fn bundle_file(dir: &Path) -> PathBuf {
    dir.join("bundle.pem")
}

/// Stored ACME account wrapper tying credentials to the directory URL they belong to.
#[derive(Serialize, Deserialize)]
struct StoredAccount {
    directory_url: String,
    credentials: instant_acme::AccountCredentials,
}

fn read_stored_account(
    acct_file: &Path,
) -> Option<(Option<String>, instant_acme::AccountCredentials)> {
    let text = std::fs::read_to_string(acct_file).ok()?;
    if let Ok(wrapped) = serde_json::from_str::<StoredAccount>(&text) {
        return Some((Some(wrapped.directory_url), wrapped.credentials));
    }
    // Backward-compatible fallback for bare `AccountCredentials` written by earlier versions.
    let legacy_dir = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("directory")?.as_str().map(String::from));
    match serde_json::from_str::<instant_acme::AccountCredentials>(&text) {
        Ok(creds) => Some((legacy_dir, creds)),
        Err(e) => {
            tracing::warn!("acme: ignoring unreadable {}: {e}", acct_file.display());
            None
        }
    }
}

fn stored_directory_url(dir: &Path) -> Option<String> {
    let (acct_file, _, _) = files(dir);
    let text = std::fs::read_to_string(&acct_file).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v.get("directory_url")
        .or_else(|| v.get("directory"))
        .and_then(|s| s.as_str())
        .map(String::from)
}

/// Install a previously issued certificate from `dir`. `Ok(false)` if none stored.
/// Validates cert/key pair match and falls back to the atomic `bundle.pem` if `cert.pem`/`key.pem`
/// were torn across a crash.
pub fn load_existing(store: &CertStore, dir: &Path) -> Result<bool> {
    let (_, cert, key) = files(dir);
    let bundle = bundle_file(dir);
    if !cert.exists() && !key.exists() && !bundle.exists() {
        return Ok(false);
    }
    if cert.exists() && key.exists() {
        let pair_res = std::fs::read(&cert)
            .with_context(|| format!("reading {}", cert.display()))
            .and_then(|c| {
                let k =
                    std::fs::read(&key).with_context(|| format!("reading {}", key.display()))?;
                store.install_pem(&c, &k)
            });
        match pair_res {
            Ok(()) => return Ok(true),
            Err(e) if bundle.exists() => {
                tracing::warn!(
                    "acme: cert.pem/key.pem unusable ({e:#}), falling back to {}",
                    bundle.display()
                );
            }
            Err(e) => return Err(e),
        }
    }
    if bundle.exists() {
        let data =
            std::fs::read(&bundle).with_context(|| format!("reading {}", bundle.display()))?;
        store.install_pem(&data, &data)?;
        return Ok(true);
    }
    bail!("acme: incomplete certificate pair in {}", dir.display());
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

/// Whether the loaded certificate's SAN DNS names match `configured` (case-insensitive set equality).
pub fn domains_match(cert_domains: Option<&BTreeSet<String>>, configured: &[String]) -> bool {
    let Some(have) = cert_domains else {
        return false;
    };
    let want: BTreeSet<String> = configured
        .iter()
        .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
        .collect();
    *have == want
}

/// Whether a new certificate must be issued now (missing, expiring, domain set changed, or ACME
/// directory changed).
pub fn needs_renewal(store: &CertStore, cfg: &AcmeConfig, dir: &Path, now: SystemTime) -> bool {
    let renew_before = Duration::from_secs(cfg.renew_before_days * 86_400);
    if due(store.not_after(), renew_before, now) {
        return true;
    }
    if !domains_match(store.leaf_dns_names().as_ref(), &cfg.domains) {
        return true;
    }
    stored_directory_url(dir).is_some_and(|d| d != cfg.directory_url)
}

/// Background task: issue when missing, renew `renew_before_days` before expiry, or re-issue
/// immediately when `domains` or `directory_url` change.
pub async fn renewer(
    cfg: AcmeConfig,
    dir: PathBuf,
    store: Arc<CertStore>,
    mut stop: watch::Receiver<bool>,
) {
    let mut failures = 0u32;
    loop {
        if *stop.borrow() {
            return;
        }
        let wait = if needs_renewal(&store, &cfg, &dir, SystemTime::now()) {
            match issue_with_stop(&cfg, &dir, &store, None, Some(stop.clone())).await {
                Ok(()) => {
                    failures = 0;
                    crate::alerts::resolved("acme:renew");
                    tracing::info!(domains = ?cfg.domains, "acme: certificate issued");
                    Duration::from_secs(12 * 3600)
                }
                Err(_) if *stop.borrow() => return,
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

fn tmp_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".tmp");
    PathBuf::from(os)
}

fn write_private_tmp(tmp: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(tmp)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = tmp_path(path);
    if let Err(e) = write_private_tmp(&tmp, data) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        sync_dir(parent);
    }
    Ok(())
}

/// Write and fsync all temp files (`0600`) before renaming any live file, and persist a combined
/// `bundle.pem` atomically so a crash between renames never leaves an unrecoverable mismatched pair.
fn persist_cert_and_key(dir: &Path, cert_pem: &[u8], key_pem: &[u8]) -> Result<()> {
    let (_, cert, key) = files(dir);
    let bundle = bundle_file(dir);
    let mut combined = Vec::with_capacity(cert_pem.len() + key_pem.len() + 1);
    combined.extend_from_slice(cert_pem);
    if !combined.ends_with(b"\n") {
        combined.push(b'\n');
    }
    combined.extend_from_slice(key_pem);

    let bundle_tmp = tmp_path(&bundle);
    let key_tmp = tmp_path(&key);
    let cert_tmp = tmp_path(&cert);

    let staged = (|| -> Result<()> {
        write_private_tmp(&bundle_tmp, &combined)?;
        write_private_tmp(&key_tmp, key_pem)?;
        write_private_tmp(&cert_tmp, cert_pem)?;
        Ok(())
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&bundle_tmp);
        let _ = std::fs::remove_file(&key_tmp);
        let _ = std::fs::remove_file(&cert_tmp);
        return Err(e);
    }

    std::fs::rename(&bundle_tmp, &bundle)?;
    std::fs::rename(&key_tmp, &key)?;
    std::fs::rename(&cert_tmp, &cert)?;
    sync_dir(dir);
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
    if let Some((stored_dir, creds)) = read_stored_account(&acct_file) {
        if stored_dir
            .as_deref()
            .is_none_or(|d| d == cfg.directory_url.as_str())
        {
            return Ok(mk(&mut http)?.from_credentials(creds).await?);
        }
        tracing::info!(
            "acme: directory_url changed ({} -> {}), creating new account",
            stored_dir.as_deref().unwrap_or("<unknown>"),
            cfg.directory_url
        );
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
    let stored = StoredAccount {
        directory_url: cfg.directory_url.clone(),
        credentials: creds,
    };
    write_private(&acct_file, serde_json::to_string(&stored)?.as_bytes())?;
    Ok(acct)
}

/// Ensures created Cloudflare DNS-01 TXT records are deleted on normal exit, errors, shutdown, or
/// external task cancellation.
struct TxtCleanupGuard {
    cf: Arc<Cloudflare>,
    records: std::sync::Mutex<Vec<(String, String)>>,
}

impl TxtCleanupGuard {
    fn new(cf: Arc<Cloudflare>) -> Self {
        Self {
            cf,
            records: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn record(&self, zone: String, id: String) {
        self.records.lock().unwrap().push((zone, id));
    }

    async fn cleanup(&self) {
        let recs = std::mem::take(&mut *self.records.lock().unwrap());
        for (zone, id) in recs {
            if let Err(e) = self.cf.delete(&zone, &id).await {
                tracing::warn!("acme: TXT cleanup failed: {e:#}");
            }
        }
    }
}

impl Drop for TxtCleanupGuard {
    fn drop(&mut self) {
        let recs = std::mem::take(&mut *self.records.lock().unwrap());
        if recs.is_empty() {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let cf = self.cf.clone();
            handle.spawn(async move {
                for (zone, id) in recs {
                    if let Err(e) = cf.delete(&zone, &id).await {
                        tracing::warn!("acme: TXT cleanup on drop failed: {e:#}");
                    }
                }
            });
        }
    }
}

async fn await_or_stop<F: Future>(
    stop: &mut Option<watch::Receiver<bool>>,
    fut: F,
) -> Result<F::Output> {
    let Some(rx) = stop.as_mut() else {
        return Ok(fut.await);
    };
    if *rx.borrow() {
        bail!("acme: cancelled by shutdown");
    }
    tokio::select! {
        _ = rx.changed() => bail!("acme: cancelled by shutdown"),
        out = fut => Ok(out),
    }
}

/// Run one DNS-01 order and install + persist the result. `http` overrides the ACME HTTP client (tests).
pub async fn issue(
    cfg: &AcmeConfig,
    dir: &Path,
    store: &CertStore,
    http: Option<Box<dyn instant_acme::HttpClient>>,
) -> Result<()> {
    issue_with_stop(cfg, dir, store, http, None).await
}

/// Like [`issue`], cancelling cleanly and removing Cloudflare TXT records if `stop` triggers.
pub async fn issue_with_stop(
    cfg: &AcmeConfig,
    dir: &Path,
    store: &CertStore,
    http: Option<Box<dyn instant_acme::HttpClient>>,
    mut stop: Option<watch::Receiver<bool>>,
) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let cf = Arc::new(Cloudflare::new(&cfg.cloudflare)?);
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
    let cleanup = TxtCleanupGuard::new(cf.clone());
    let result = async {
        {
            let mut auths = order.authorizations();
            while let Some(a) = auths.next().await {
                if stop.as_ref().is_some_and(|rx| *rx.borrow()) {
                    bail!("acme: cancelled by shutdown");
                }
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
                cleanup.record(zone, rec);
            }
        }
        await_or_stop(
            &mut stop,
            tokio::time::sleep(Duration::from_secs(cfg.propagation_secs)),
        )
        .await?;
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
        let status = await_or_stop(&mut stop, order.poll_ready(&retry)).await??;
        if status != OrderStatus::Ready {
            bail!("order ended in state {status:?}");
        }
        let key_pem = await_or_stop(&mut stop, order.finalize()).await??;
        let chain = await_or_stop(&mut stop, order.poll_certificate(&retry)).await??;
        Ok((chain, key_pem))
    }
    .await;
    cleanup.cleanup().await;
    let (chain, key_pem) = result?;
    store
        .install_pem(chain.as_bytes(), key_pem.as_bytes())
        .context("issued certificate unusable")?;
    persist_cert_and_key(dir, chain.as_bytes(), key_pem.as_bytes())?;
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
        acct_creates: usize,
        fail_challenge: bool,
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
                acct_creates: 0,
                fail_challenge: false,
            })))
        }

        fn acct_creates(&self) -> usize {
            self.0.lock().unwrap().acct_creates
        }

        fn reset_order(&self) {
            let mut s = self.0.lock().unwrap();
            s.ready = false;
            s.cert = None;
        }

        fn set_fail_challenge(&self, fail: bool) {
            self.0.lock().unwrap().fail_challenge = fail;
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
                ("GET", "/dir") | ("GET", "/dir-staging") => (
                    200,
                    None,
                    j(serde_json::json!({
                        "newNonce": format!("{BASE}/nonce"), "newAccount": format!("{BASE}/acct"), "newOrder": format!("{BASE}/order"),
                    })),
                ),
                ("HEAD", "/nonce") => (200, None, String::new()),
                ("POST", "/acct") => {
                    s.acct_creates += 1;
                    (
                        201,
                        Some(format!("{BASE}/acct/{}", s.acct_creates)),
                        j(serde_json::json!({"status": "valid"})),
                    )
                }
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
                    if s.fail_challenge {
                        return (
                            500,
                            None,
                            j(serde_json::json!({
                                "type": "urn:ietf:params:acme:error:serverInternal",
                                "detail": "injected failure",
                            })),
                        );
                    }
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

    #[test]
    fn domains_change_triggers_immediate_renewal() {
        let dir = std::env::temp_dir().join(format!("warren-acme-domains-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ck = rcgen::generate_simple_self_signed(vec!["a.example.test".into()]).unwrap();
        let store = CertStore::default();
        store
            .install_pem(
                ck.cert.pem().as_bytes(),
                ck.signing_key.serialize_pem().as_bytes(),
            )
            .unwrap();
        let mut cfg = AcmeConfig {
            domains: vec!["A.Example.Test".into()],
            email: None,
            directory_url: format!("{BASE}/dir"),
            renew_before_days: 1,
            propagation_secs: 0,
            cloudflare: CloudflareConfig {
                api_token_env: "UNUSED".into(),
                zone_id: Some("z".into()),
                api_url: "http://127.0.0.1:9".into(),
            },
        };
        assert!(!needs_renewal(&store, &cfg, &dir, SystemTime::now()));
        cfg.domains.push("b.example.test".into());
        assert!(needs_renewal(&store, &cfg, &dir, SystemTime::now()));
        cfg.domains = vec!["b.example.test".into()];
        assert!(needs_renewal(&store, &cfg, &dir, SystemTime::now()));
    }

    #[tokio::test]
    async fn directory_url_change_creates_new_account_and_triggers_renewal() {
        let (api, _log) = mock_cloudflare("s3cret-dir").await;
        let env = format!("WARREN_TEST_CF_DIR_{}", std::process::id());
        // SAFETY: test-unique variable name, set before any reader runs.
        unsafe { std::env::set_var(&env, "s3cret-dir") };
        let mut cfg = AcmeConfig {
            domains: vec!["dns.example.test".into()],
            email: Some("ops@example.test".into()),
            directory_url: format!("{BASE}/dir"),
            renew_before_days: 1,
            propagation_secs: 0,
            cloudflare: CloudflareConfig {
                api_token_env: env,
                zone_id: Some("zone1".into()),
                api_url: api,
            },
        };
        let dir =
            std::env::temp_dir().join(format!("warren-acme-dirchange-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ca = MockCa::new("dns.example.test");
        let store = CertStore::default();

        // First issuance creates account #1.
        issue(&cfg, &dir, &store, Some(Box::new(ca.clone())))
            .await
            .unwrap();
        assert_eq!(ca.acct_creates(), 1);
        assert!(!needs_renewal(&store, &cfg, &dir, SystemTime::now()));

        // Same directory reuses account #1.
        ca.reset_order();
        issue(&cfg, &dir, &store, Some(Box::new(ca.clone())))
            .await
            .unwrap();
        assert_eq!(ca.acct_creates(), 1);

        // Switching directory_url marks renewal due and creates account #2.
        cfg.directory_url = format!("{BASE}/dir-staging");
        assert!(needs_renewal(&store, &cfg, &dir, SystemTime::now()));
        ca.reset_order();
        issue(&cfg, &dir, &store, Some(Box::new(ca.clone())))
            .await
            .unwrap();
        assert_eq!(ca.acct_creates(), 2);
        assert!(!needs_renewal(&store, &cfg, &dir, SystemTime::now()));

        // Backward-compatible legacy bare AccountCredentials file is still accepted when its
        // directory matches, and rejected when it differs.
        let (acct_file, _, _) = files(&dir);
        let wrapped: StoredAccount =
            serde_json::from_str(&std::fs::read_to_string(&acct_file).unwrap()).unwrap();
        write_private(
            &acct_file,
            serde_json::to_string(&wrapped.credentials)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        ca.reset_order();
        issue(&cfg, &dir, &store, Some(Box::new(ca.clone())))
            .await
            .unwrap();
        assert_eq!(ca.acct_creates(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn txt_cleanup_runs_on_stop_cancellation_and_errors() {
        let (api, log) = mock_cloudflare("s3cret-cancel").await;
        let env = format!("WARREN_TEST_CF_CANCEL_{}", std::process::id());
        // SAFETY: test-unique variable name, set before any reader runs.
        unsafe { std::env::set_var(&env, "s3cret-cancel") };
        let dir = std::env::temp_dir().join(format!("warren-acme-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // Case 1: shutdown cancellation during propagation sleep cleans up TXT record.
        let cfg = AcmeConfig {
            domains: vec!["dns.example.test".into()],
            email: None,
            directory_url: format!("{BASE}/dir"),
            renew_before_days: 30,
            propagation_secs: 60,
            cloudflare: CloudflareConfig {
                api_token_env: env.clone(),
                zone_id: Some("zone1".into()),
                api_url: api.clone(),
            },
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let store = Arc::new(CertStore::default());
        let ca = MockCa::new("dns.example.test");
        let task = tokio::spawn({
            let (cfg, dir, store, ca) = (cfg.clone(), dir.clone(), store.clone(), ca.clone());
            async move { issue_with_stop(&cfg, &dir, &store, Some(Box::new(ca)), Some(stop_rx)).await }
        });
        for _ in 0..200 {
            if !log.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(log.lock().unwrap().len(), 1);
        let _ = stop_tx.send(true);
        let res = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("cancelled issuance must return promptly")
            .unwrap();
        assert!(res.is_err());
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                "add /zones/zone1/dns_records _acme-challenge.dns.example.test 43".to_string(),
                "DELETE /zones/zone1/dns_records/rec1".into(),
            ]
        );

        // Case 2: CA error after TXT creation still deletes TXT record.
        log.lock().unwrap().clear();
        ca.reset_order();
        ca.set_fail_challenge(true);
        let mut cfg_err = cfg;
        cfg_err.propagation_secs = 0;
        assert!(
            issue(&cfg_err, &dir, &store, Some(Box::new(ca)))
                .await
                .is_err()
        );
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                "add /zones/zone1/dns_records _acme-challenge.dns.example.test 43".to_string(),
                "DELETE /zones/zone1/dns_records/rec1".into(),
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_persistence_and_mismatched_pair_recovery() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("warren-acme-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ck1 = rcgen::generate_simple_self_signed(vec!["one.example.test".into()]).unwrap();
        let ck2 = rcgen::generate_simple_self_signed(vec!["two.example.test".into()]).unwrap();
        persist_cert_and_key(
            &dir,
            ck1.cert.pem().as_bytes(),
            ck1.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();

        for name in ["cert.pem", "key.pem", "bundle.pem"] {
            let p = dir.join(name);
            assert!(p.exists(), "{name} missing");
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(!tmp_path(&p).exists(), "leftover tmp for {name}");
        }

        // Simulate a crash between key.pem and cert.pem rename (mismatched key/cert):
        // load_existing recovers from the atomic bundle.pem.
        std::fs::write(dir.join("key.pem"), ck2.signing_key.serialize_pem()).unwrap();
        let recovered = CertStore::default();
        assert!(load_existing(&recovered, &dir).unwrap());
        assert_eq!(
            recovered.leaf_dns_names().unwrap(),
            BTreeSet::from(["one.example.test".to_string()])
        );

        // Without bundle.pem, a mismatched cert.pem/key.pem errors and leaves store unloaded so
        // renewer re-issues instead of failing handshakes silently.
        std::fs::remove_file(bundle_file(&dir)).unwrap();
        let broken = CertStore::default();
        assert!(load_existing(&broken, &dir).is_err());
        assert!(!broken.is_loaded());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
