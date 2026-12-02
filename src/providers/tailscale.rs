//! Tailscale provider: tailnet devices -> `<host>.<suffix>` A/AAAA rewrites.
//!
//! Two sources:
//! - `api`: `GET {api_base}/api/v2/tailnet/{tailnet}/devices` with an API key (env var named
//!   by `api_key_env`) or OAuth client credentials (env vars `oauth_client_id_env` /
//!   `oauth_client_secret_env`, exchanged at `/api/v2/oauth/token`). Secrets are never logged.
//! - `local`: the tailscaled LocalAPI (`GET /localapi/v0/status` over `socket`).
//!
//! The host label is the first label of the MagicDNS name, otherwise the sanitized hostname.
//! `tags` (any match) and `exclude_tags` filter devices. Caching/health follow the other providers.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures::future::BoxFuture;
use serde::Deserialize;

use super::ProviderStatuses;
use super::cache::{SnapshotCache, key_hash};
use crate::config::{TailscaleConfig, TailscaleSource};
use crate::rewrite::{RewriteProvider, RewriteRule, RewriteSink, RewriteTarget, normalize};

pub const NAME: &str = "tailscale";

/// One tailnet device, normalized from either source.
#[derive(Debug, Clone, PartialEq)]
pub struct Device {
    pub hostname: String,
    /// MagicDNS name (`host.tailnet.ts.net`), may be empty.
    pub dns_name: String,
    pub addresses: Vec<IpAddr>,
    pub tags: Vec<String>,
}

impl Device {
    /// DNS label for this device, if valid.
    pub fn host(&self) -> Option<String> {
        let first = self.dns_name.split('.').next().unwrap_or("");
        let raw = if first.is_empty() { self.hostname.as_str() } else { first };
        let h: String = normalize(raw)
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
            .collect();
        let h = h.trim_matches('-').to_string();
        (!h.is_empty() && h.len() <= 63).then_some(h)
    }
}

#[derive(Deserialize)]
struct ApiDevices {
    #[serde(default)]
    devices: Vec<ApiDevice>,
}

#[derive(Deserialize)]
struct ApiDevice {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LocalStatus {
    #[serde(rename = "Self")]
    me: Option<LocalPeer>,
    #[serde(default)]
    peer: BTreeMap<String, LocalPeer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LocalPeer {
    #[serde(default)]
    host_name: String,
    #[serde(default, rename = "DNSName")]
    dns_name: String,
    #[serde(default, rename = "TailscaleIPs")]
    tailscale_ips: Vec<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

fn ips(v: &[String]) -> Vec<IpAddr> {
    v.iter().filter_map(|s| s.split('/').next()?.parse().ok()).collect()
}

pub fn parse_api(body: &str) -> Result<Vec<Device>> {
    let d: ApiDevices = serde_json::from_str(body).context("decoding tailscale devices")?;
    Ok(d.devices
        .into_iter()
        .map(|d| Device { hostname: d.hostname, dns_name: d.name, addresses: ips(&d.addresses), tags: d.tags })
        .collect())
}

pub fn parse_local(body: &str) -> Result<Vec<Device>> {
    let s: LocalStatus = serde_json::from_str(body).context("decoding tailscaled status")?;
    Ok(s.me
        .into_iter()
        .chain(s.peer.into_values())
        .map(|p| Device {
            hostname: p.host_name,
            dns_name: p.dns_name,
            addresses: ips(&p.tailscale_ips),
            tags: p.tags.unwrap_or_default(),
        })
        .collect())
}

fn form_escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub struct TailscaleProvider {
    cfg: TailscaleConfig,
    statuses: ProviderStatuses,
    http: reqwest::Client,
    cache: Option<SnapshotCache>,
}

impl TailscaleProvider {
    pub fn new(cfg: TailscaleConfig, statuses: ProviderStatuses) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(cfg.timeout_ms.max(500)))
            .build()
            .unwrap_or_default();
        Self { cfg, statuses, http, cache: None }
    }

    fn source_id(&self) -> String {
        match self.cfg.source {
            TailscaleSource::Api => format!("api:{}:{}", self.cfg.api_base.trim_end_matches('/'), self.cfg.tailnet),
            TailscaleSource::Local => format!("local:{}", self.cfg.socket.display()),
        }
    }

    /// Enable the on-disk snapshot cache under `state_dir/providers/`.
    pub fn with_cache(mut self, state_dir: &Path) -> Self {
        let h = key_hash(&[&self.source_id(), &self.cfg.suffix]);
        self.cache = Some(SnapshotCache::new(state_dir, NAME, h, self.cfg.cache_max_age_secs));
        self
    }

    /// Publish the cached snapshot, if a valid one exists.
    pub fn load_cache(&self, sink: &RewriteSink) -> Option<usize> {
        let (rules, fetched_at) = self.cache.as_ref()?.load()?;
        let n = rules.len();
        sink.publish(rules);
        self.statuses.cached(NAME, n, fetched_at);
        Some(n)
    }

    fn env(name: &str) -> Option<String> {
        std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
    }

    /// Bearer token: API key, else OAuth client-credentials exchange.
    async fn token(&self) -> Result<String> {
        if let Some(k) = Self::env(&self.cfg.api_key_env) {
            return Ok(k);
        }
        let (Some(id), Some(secret)) =
            (Self::env(&self.cfg.oauth_client_id_env), Self::env(&self.cfg.oauth_client_secret_env))
        else {
            bail!(
                "no credentials: set env {} or {} + {}",
                self.cfg.api_key_env,
                self.cfg.oauth_client_id_env,
                self.cfg.oauth_client_secret_env
            );
        };
        let url = format!("{}/api/v2/oauth/token", self.cfg.api_base.trim_end_matches('/'));
        let body = format!(
            "grant_type=client_credentials&client_id={}&client_secret={}",
            form_escape(&id),
            form_escape(&secret)
        );
        let resp = self
            .http
            .post(&url)
            .header(http::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .context("tailscale oauth request")?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            // Response bodies never echo the secret; still truncate.
            bail!("tailscale oauth HTTP {status}: {}", text.chars().take(200).collect::<String>());
        }
        #[derive(Deserialize)]
        struct Tok {
            access_token: String,
        }
        Ok(serde_json::from_str::<Tok>(&text).context("decoding oauth token")?.access_token)
    }

    pub async fn fetch(&self) -> Result<Vec<Device>> {
        match self.cfg.source {
            TailscaleSource::Local => {
                let fut = super::docker::unix_get_host(&self.cfg.socket, "local-tailscaled.sock", "/localapi/v0/status");
                let body = tokio::time::timeout(Duration::from_millis(self.cfg.timeout_ms.max(500)), fut)
                    .await
                    .context("tailscaled LocalAPI timeout")??;
                parse_local(&body)
            }
            TailscaleSource::Api => {
                let token = self.token().await?;
                let url = format!(
                    "{}/api/v2/tailnet/{}/devices",
                    self.cfg.api_base.trim_end_matches('/'),
                    form_escape(&self.cfg.tailnet)
                );
                let resp = self.http.get(&url).bearer_auth(&token).send().await.context("tailscale request")?;
                let status = resp.status();
                let body = resp.text().await?;
                if !status.is_success() {
                    bail!("tailscale HTTP {status}: {}", body.chars().take(200).collect::<String>());
                }
                parse_api(&body)
            }
        }
    }

    fn wanted(&self, d: &Device) -> bool {
        let tags: Vec<String> = d.tags.iter().map(|t| t.to_lowercase()).collect();
        let has = |t: &String| tags.contains(&t.to_lowercase());
        (self.cfg.tags.is_empty() || self.cfg.tags.iter().any(has)) && !self.cfg.exclude_tags.iter().any(has)
    }

    /// Devices -> rules, sorted by name. Duplicate names merge addresses.
    pub fn rules(&self, devices: &[Device]) -> Vec<RewriteRule> {
        let suffix = normalize(&self.cfg.suffix);
        let mut map: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
        for d in devices.iter().filter(|d| self.wanted(d)) {
            let Some(h) = d.host() else { continue };
            let e = map.entry(format!("{h}.{suffix}")).or_default();
            for ip in &d.addresses {
                if (ip.is_ipv4() || self.cfg.ipv6) && !e.contains(ip) {
                    e.push(*ip);
                }
            }
        }
        map.into_iter()
            .filter(|(_, ips)| !ips.is_empty())
            .map(|(pattern, mut ips)| {
                ips.sort();
                RewriteRule { pattern, target: RewriteTarget::Answer { ips, ttl: self.cfg.ttl }, view: Default::default() }
            })
            .collect()
    }

    pub async fn refresh(&self, sink: &RewriteSink) -> Result<usize> {
        match self.fetch().await {
            Ok(devs) => {
                let rules = self.rules(&devs);
                let n = rules.len();
                if let Some(c) = &self.cache
                    && let Err(e) = c.store(&rules)
                {
                    tracing::warn!("tailscale: writing snapshot cache {} failed: {e:#}", c.path().display());
                }
                sink.publish(rules);
                self.statuses.ok(NAME, n);
                Ok(n)
            }
            Err(e) => {
                tracing::warn!("tailscale refresh failed, keeping last snapshot: {e:#}");
                self.statuses.failed(NAME, &e);
                Err(e)
            }
        }
    }
}

impl RewriteProvider for TailscaleProvider {
    fn name(&self) -> &str {
        NAME
    }
    fn run(self: Arc<Self>, sink: RewriteSink) -> BoxFuture<'static, Result<()>> {
        Box::pin(async move {
            loop {
                let _ = self.refresh(&sink).await;
                tokio::time::sleep(Duration::from_secs(self.cfg.refresh_secs.max(1))).await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const API: &str = r#"{"devices":[
        {"hostname":"nas","name":"nas.tail1234.ts.net","addresses":["100.64.0.1","fd7a:115c:a1e0::1"],"tags":["tag:server"]},
        {"hostname":"Bob's Phone","name":"","addresses":["100.64.0.2"],"tags":[]},
        {"hostname":"ci","name":"ci.tail1234.ts.net","addresses":["100.64.0.3"],"tags":["tag:server","tag:ephemeral"]}
    ]}"#;

    const LOCAL: &str = r#"{"Self":{"HostName":"me","DNSName":"me.tail1234.ts.net.","TailscaleIPs":["100.64.0.9"]},
        "Peer":{"k1":{"HostName":"nas","DNSName":"nas.tail1234.ts.net.","TailscaleIPs":["100.64.0.1","fd7a:115c:a1e0::1"],"Tags":["tag:server"]}}}"#;

    fn cfg() -> TailscaleConfig {
        TailscaleConfig { suffix: "ts.asdf.cafe".into(), ..Default::default() }
    }

    fn answer(r: &RewriteRule) -> (String, Vec<String>) {
        let RewriteTarget::Answer { ips, .. } = &r.target else { panic!() };
        (r.pattern.clone(), ips.iter().map(|i| i.to_string()).collect())
    }

    #[test]
    fn rules_and_tag_filters() {
        let devs = parse_api(API).unwrap();
        let p = TailscaleProvider::new(cfg(), ProviderStatuses::default());
        let r: Vec<_> = p.rules(&devs).iter().map(answer).collect();
        assert_eq!(
            r,
            vec![
                ("bob-s-phone.ts.asdf.cafe".into(), vec!["100.64.0.2".into()]),
                ("ci.ts.asdf.cafe".into(), vec!["100.64.0.3".into()]),
                ("nas.ts.asdf.cafe".into(), vec!["100.64.0.1".into(), "fd7a:115c:a1e0::1".into()]),
            ]
        );
        let p = TailscaleProvider::new(
            TailscaleConfig {
                tags: vec!["tag:server".into()],
                exclude_tags: vec!["tag:ephemeral".into()],
                ipv6: false,
                ..cfg()
            },
            ProviderStatuses::default(),
        );
        let r: Vec<_> = p.rules(&devs).iter().map(answer).collect();
        assert_eq!(r, vec![("nas.ts.asdf.cafe".into(), vec!["100.64.0.1".into()])]);
    }

    #[test]
    fn local_status() {
        let devs = parse_local(LOCAL).unwrap();
        let p = TailscaleProvider::new(cfg(), ProviderStatuses::default());
        let names: Vec<_> = p.rules(&devs).into_iter().map(|r| r.pattern).collect();
        assert_eq!(names, vec!["me.ts.asdf.cafe", "nas.ts.asdf.cafe"]);
    }

    /// Mock HTTP server: answers each request via `f(request_text)`, captures requests.
    async fn mock(
        f: fn(&str) -> (u16, String),
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut req = Vec::new();
                    loop {
                        let n = s.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&buf[..n]);
                        let t = String::from_utf8_lossy(&req).to_string();
                        if let Some(i) = t.find("\r\n\r\n") {
                            let cl = t[..i]
                                .lines()
                                .find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                                .unwrap_or(0);
                            if req.len() >= i + 4 + cl {
                                break;
                            }
                        }
                    }
                    let t = String::from_utf8_lossy(&req).to_string();
                    let (code, body) = f(&t);
                    tx.send(t).unwrap();
                    let resp = format!("HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    s.write_all(resp.as_bytes()).await.unwrap();
                });
            }
        });
        (format!("http://{addr}"), rx)
    }

    #[tokio::test]
    async fn api_with_key_and_stale_on_failure() {
        let (base, mut rx) = mock(|req| {
            if req.contains("Bearer good") { (200, API.to_string()) } else { (401, "nope".into()) }
        })
        .await;
        let env = format!("WARREN_TEST_TS_KEY_{}", std::process::id());
        unsafe { std::env::set_var(&env, "good") };
        let st = ProviderStatuses::default();
        let p = TailscaleProvider::new(
            TailscaleConfig { api_base: base, api_key_env: env.clone(), ..cfg() },
            st.clone(),
        );
        let store = crate::rewrite::RewriteStore::default();
        let sink = store.sink(NAME);
        assert_eq!(p.refresh(&sink).await.unwrap(), 3);
        let req = rx.recv().await.unwrap();
        assert!(req.starts_with("GET /api/v2/tailnet/-/devices HTTP/1.1"), "{req}");
        assert_eq!(st.get(NAME).unwrap().state, "ok");
        unsafe { std::env::set_var(&env, "bad") };
        let e = p.refresh(&sink).await.unwrap_err().to_string();
        assert!(e.contains("401") && !e.contains("bad"), "{e}");
        let s = st.get(NAME).unwrap();
        assert_eq!((s.state.as_str(), s.rules), ("stale", 3));
        unsafe { std::env::remove_var(&env) };
    }

    #[tokio::test]
    async fn api_with_oauth() {
        let (base, mut rx) = mock(|req| {
            if req.starts_with("POST /api/v2/oauth/token") {
                assert!(req.contains("grant_type=client_credentials&client_id=cid&client_secret=s%26cret"), "{req}");
                (200, r#"{"access_token":"tok","token_type":"Bearer"}"#.into())
            } else if req.contains("Bearer tok") {
                (200, API.to_string())
            } else {
                (401, "".into())
            }
        })
        .await;
        let pid = std::process::id();
        let (id_env, sec_env) = (format!("WARREN_TEST_TS_ID_{pid}"), format!("WARREN_TEST_TS_SEC_{pid}"));
        unsafe {
            std::env::set_var(&id_env, "cid");
            std::env::set_var(&sec_env, "s&cret");
        }
        let p = TailscaleProvider::new(
            TailscaleConfig {
                api_base: base,
                api_key_env: format!("WARREN_TEST_TS_NOKEY_{pid}"),
                oauth_client_id_env: id_env,
                oauth_client_secret_env: sec_env,
                ..cfg()
            },
            ProviderStatuses::default(),
        );
        assert_eq!(p.fetch().await.unwrap().len(), 3);
        assert!(rx.recv().await.unwrap().starts_with("POST "));
        assert!(rx.recv().await.unwrap().starts_with("GET "));
    }

    #[tokio::test]
    async fn local_api_socket() {
        let p = std::env::temp_dir().join(format!("warren-ts-{pid}.sock", pid = std::process::id()));
        let _ = std::fs::remove_file(&p);
        let l = tokio::net::UnixListener::bind(&p).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let mut req = Vec::new();
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).await.unwrap();
                req.extend_from_slice(&buf[..n]);
            }
            let t = String::from_utf8_lossy(&req).to_lowercase();
            assert!(t.starts_with("get /localapi/v0/status http/1.1") && t.contains("host: local-tailscaled.sock"), "{t}");
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{LOCAL}", LOCAL.len());
            s.write_all(resp.as_bytes()).await.unwrap();
        });
        let prov = TailscaleProvider::new(
            TailscaleConfig { source: TailscaleSource::Local, socket: p.clone(), ..cfg() },
            ProviderStatuses::default(),
        );
        assert_eq!(prov.fetch().await.unwrap().len(), 2);
        let _ = std::fs::remove_file(&p);
    }
}
