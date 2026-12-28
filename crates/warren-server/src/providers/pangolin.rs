//! Pangolin provider: publishes rewrites for every Pangolin resource with a `fullDomain`.
//!
//! Uses the integration API `GET {endpoint}/v1/org/{org_id}/resources` (Bearer API key,
//! paginated). Resources with a target on a local site (`sites`) answer `local_answer`
//! (the local Caddy); all other resources resolve upstream (the public Pangolin edge).
//! On API failure the last-good snapshot stays published and status becomes `stale`.
//! Snapshots are cached on disk (`state_dir/providers/pangolin.json`, see [`super::cache`])
//! and loaded before the first fetch, so a Pangolin outage at restart keeps rules live.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures::future::BoxFuture;
use serde::Deserialize;

use super::ProviderStatuses;
use super::cache::{SnapshotCache, key_hash};
use warren_config::PangolinConfig;
use warren_dns_data::rewrite::{
    RewriteProvider, RewriteRule, RewriteSink, RewriteTarget, normalize,
};

pub const NAME: &str = "pangolin";
const PAGE_SIZE: usize = 100;

#[derive(Debug, Deserialize)]
struct Envelope {
    data: Option<Data>,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct Data {
    #[serde(default)]
    resources: Vec<Resource>,
    pagination: Option<Pagination>,
}

#[derive(Debug, Deserialize)]
struct Pagination {
    total: usize,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resource {
    #[serde(default)]
    pub full_domain: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub sites: Vec<Site>,
    #[serde(default)]
    pub targets: Vec<Target>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Site {
    #[serde(default)]
    pub site_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    #[serde(default)]
    pub site_name: Option<String>,
}

pub struct PangolinProvider {
    cfg: PangolinConfig,
    statuses: ProviderStatuses,
    http: reqwest::Client,
    cache: Option<SnapshotCache>,
    base_dir: Option<PathBuf>,
}

impl PangolinProvider {
    pub fn new(cfg: PangolinConfig, statuses: ProviderStatuses) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(cfg.timeout_ms.max(500)))
            .build()
            .unwrap_or_default();
        Self {
            cfg,
            statuses,
            http,
            cache: None,
            base_dir: None,
        }
    }

    /// Resolve a relative `api_key_file` against `dir` (absolute paths are left as-is).
    pub fn with_base_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.base_dir = Some(dir.into());
        self
    }

    /// Enable the on-disk snapshot cache under `state_dir/providers/`.
    pub fn with_cache(mut self, state_dir: &std::path::Path) -> Self {
        let h = key_hash(&[self.cfg.endpoint.trim_end_matches('/'), &self.cfg.org_id]);
        self.cache = Some(SnapshotCache::new(
            state_dir,
            NAME,
            h,
            self.cfg.cache_max_age_secs,
        ));
        self
    }

    /// Publish the cached snapshot, if a valid one exists. Returns the rule count.
    pub fn load_cache(&self, sink: &RewriteSink) -> Option<usize> {
        let (rules, fetched_at) = self.cache.as_ref()?.load()?;
        let n = rules.len();
        sink.publish(rules);
        self.statuses.cached(NAME, n, fetched_at);
        tracing::info!(
            rules = n,
            fetched_at,
            "pangolin: serving cached snapshot until first live fetch"
        );
        Some(n)
    }

    fn api_key(&self) -> Result<String> {
        let key = match &self.cfg.api_key_file {
            Some(f) => {
                let path = if f.is_relative()
                    && let Some(base) = &self.base_dir
                {
                    base.join(f)
                } else {
                    f.clone()
                };
                std::fs::read_to_string(&path)
                    .with_context(|| format!("reading api_key_file {}", path.display()))?
            }
            None => std::env::var(&self.cfg.api_key_env)
                .with_context(|| format!("env {} not set", self.cfg.api_key_env))?,
        };
        let key = key.trim().to_string();
        if key.is_empty() {
            bail!("pangolin api key is empty");
        }
        Ok(key)
    }

    pub async fn fetch(&self) -> Result<Vec<Resource>> {
        let key = self.api_key()?;
        let base = self.cfg.endpoint.trim_end_matches('/');
        let mut out = vec![];
        for page in 1.. {
            let url = format!(
                "{base}/v1/org/{}/resources?pageSize={PAGE_SIZE}&page={page}",
                self.cfg.org_id
            );
            let resp = self
                .http
                .get(&url)
                .bearer_auth(&key)
                .send()
                .await
                .context("pangolin request")?;
            let status = resp.status();
            let body = resp.text().await?;
            if !status.is_success() {
                bail!(
                    "pangolin HTTP {status}: {}",
                    body.chars().take(200).collect::<String>()
                );
            }
            let env: Envelope =
                serde_json::from_str(&body).context("decoding pangolin response")?;
            let data = env
                .data
                .with_context(|| format!("pangolin: no data ({})", env.message))?;
            let n = data.resources.len();
            out.extend(data.resources);
            let total = data.pagination.map(|p| p.total).unwrap_or(0);
            if n < PAGE_SIZE || (total > 0 && out.len() >= total) || page > 1000 {
                break;
            }
        }
        Ok(out)
    }

    /// Turn resources into rules. Deterministic (sorted by domain).
    pub fn rules(&self, resources: &[Resource]) -> Vec<RewriteRule> {
        let local: Vec<String> = self.cfg.sites.iter().map(|s| s.to_lowercase()).collect();
        let mut map: BTreeMap<String, bool> = BTreeMap::new();
        for r in resources.iter().filter(|r| r.enabled) {
            let Some(d) = r
                .full_domain
                .as_deref()
                .map(normalize)
                .filter(|d| !d.is_empty())
            else {
                continue;
            };
            let is_local = r
                .sites
                .iter()
                .map(|s| s.site_name.as_str())
                .chain(r.targets.iter().filter_map(|t| t.site_name.as_deref()))
                .any(|n| local.contains(&n.to_lowercase()));
            *map.entry(d).or_default() |= is_local;
        }
        map.into_iter()
            .map(|(pattern, is_local)| RewriteRule {
                pattern,
                target: if is_local {
                    RewriteTarget::Answer {
                        ips: self.cfg.local_answer.clone(),
                        ttl: self.cfg.ttl,
                    }
                } else {
                    RewriteTarget::Upstream
                },
                view: Default::default(),
            })
            .collect()
    }

    /// One refresh cycle: publish on success, keep last-good on failure.
    pub async fn refresh(&self, sink: &RewriteSink) -> Result<usize> {
        match self.fetch().await {
            Ok(res) => {
                let rules = self.rules(&res);
                let n = rules.len();
                if let Some(c) = &self.cache
                    && let Err(e) = c.store(&rules)
                {
                    tracing::warn!(
                        "pangolin: writing snapshot cache {} failed: {e:#}",
                        c.path().display()
                    );
                }
                sink.publish(rules);
                self.statuses.ok(NAME, n);
                Ok(n)
            }
            Err(e) => {
                tracing::warn!("pangolin refresh failed, keeping last snapshot: {e:#}");
                self.statuses.failed(NAME, &e);
                Err(e)
            }
        }
    }
}

impl RewriteProvider for PangolinProvider {
    fn name(&self) -> &str {
        NAME
    }
    fn run(self: Arc<Self>, sink: RewriteSink) -> BoxFuture<'static, Result<()>> {
        Box::pin(async move {
            let mut timer = warren_plugins::RefreshTimer::new(self.cfg.refresh_secs);
            loop {
                timer.wait(self.refresh(&sink).await.is_ok()).await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn pagination_continues_when_pagination_field_is_absent() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            for page in 1..=2 {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains(&format!("page={page}")), "{req}");
                let count = if page == 1 { PAGE_SIZE } else { 3 };
                let resources: Vec<_> = (0..count)
                    .map(|i| {
                        serde_json::json!({
                            "fullDomain": format!("r{page}-{i}.example"),
                            "enabled": true,
                            "sites": [{ "siteName": "Home" }]
                        })
                    })
                    .collect();
                // Omit `pagination` field completely to verify we don't stop after page 1.
                let body = serde_json::json!({ "data": { "resources": resources } }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let dir = std::env::temp_dir().join(format!(
            "warren-pangolin-pg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("key.txt"), "secret\n").unwrap();
        let cfg = PangolinConfig {
            endpoint: format!("http://{addr}"),
            api_key_file: Some(PathBuf::from("key.txt")),
            ..Default::default()
        };
        let prov = PangolinProvider::new(cfg, ProviderStatuses::default()).with_base_dir(&dir);
        let res = prov.fetch().await.unwrap();
        assert_eq!(res.len(), PAGE_SIZE + 3);
        std::fs::remove_dir_all(&dir).ok();
    }
}
