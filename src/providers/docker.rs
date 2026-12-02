//! Docker provider: containers on a network -> `<name>.<suffix>` rewrites.
//!
//! Talks to the Docker Engine API over its unix socket (`GET /containers/json`
//! filtered by network). The host name is the `warren.host` label, otherwise the
//! container name lowercased. Optionally writes a Caddy `map` snippet.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures::future::BoxFuture;
use serde::Deserialize;
use tokio::net::UnixStream;

use super::ProviderStatuses;
use super::cache::{SnapshotCache, key_hash};
use crate::config::DockerConfig;
use crate::rewrite::{RewriteProvider, RewriteRule, RewriteSink, RewriteTarget, normalize};

pub const NAME: &str = "docker";
pub const HOST_LABEL: &str = "warren.host";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Container {
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl Container {
    /// DNS label for this container, if valid.
    pub fn host(&self) -> Option<String> {
        let raw = match self.labels.get(HOST_LABEL) {
            Some(h) => h.clone(),
            None => self.names.first()?.trim_start_matches('/').to_string(),
        };
        let h = normalize(&raw);
        let ok = !h.is_empty()
            && h.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        ok.then_some(h)
    }
    /// Container name without the leading slash (Caddy upstream host on the network).
    pub fn name(&self) -> Option<&str> {
        self.names.first().map(|n| n.trim_start_matches('/'))
    }
}

/// HTTP/1.1 GET over a unix socket (hyper client). Returns the body on 200.
pub async fn unix_get(socket: &Path, path: &str) -> Result<String> {
    unix_get_host(socket, "docker", path).await
}

/// [`unix_get`] with an explicit `Host` header (tailscaled LocalAPI checks it).
pub async fn unix_get_host(socket: &Path, host: &str, path: &str) -> Result<String> {
    use http_body_util::{BodyExt, Empty};
    use hyper::body::Bytes;
    let s = UnixStream::connect(socket)
        .await
        .with_context(|| format!("connecting {}", socket.display()))?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s)).await?;
    let conn = tokio::spawn(conn);
    let req = hyper::Request::get(path)
        .header(http::header::HOST, host)
        .body(Empty::<Bytes>::new())?;
    let resp = sender
        .send_request(req)
        .await
        .with_context(|| format!("unix API {path}"))?;
    let status = resp.status();
    let body = resp.into_body().collect().await?.to_bytes();
    drop(sender);
    let _ = conn.await;
    if status != http::StatusCode::OK {
        bail!(
            "unix API {path}: {status}: {}",
            String::from_utf8_lossy(&body)
                .chars()
                .take(200)
                .collect::<String>()
        );
    }
    String::from_utf8(body.to_vec()).context("non-utf8 response")
}

pub struct DockerProvider {
    cfg: DockerConfig,
    statuses: ProviderStatuses,
    cache: Option<SnapshotCache>,
}

impl DockerProvider {
    pub fn new(cfg: DockerConfig, statuses: ProviderStatuses) -> Self {
        Self {
            cfg,
            statuses,
            cache: None,
        }
    }

    /// Enable the on-disk snapshot cache under `state_dir/providers/`.
    pub fn with_cache(mut self, state_dir: &Path) -> Self {
        let socket = self.cfg.socket.to_string_lossy().into_owned();
        let h = key_hash(&[&socket, &self.cfg.network, &self.cfg.suffix]);
        self.cache = Some(SnapshotCache::new(
            state_dir,
            NAME,
            h,
            self.cfg.cache_max_age_secs,
        ));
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

    pub async fn fetch(&self) -> Result<Vec<Container>> {
        let filter = serde_json::json!({ "network": [self.cfg.network] }).to_string();
        let path = format!("/containers/json?filters={}", urlencode(&filter));
        let body = tokio::time::timeout(Duration::from_secs(10), unix_get(&self.cfg.socket, &path))
            .await
            .context("docker API timeout")??;
        serde_json::from_str(&body).context("decoding container list")
    }

    /// host fqdn -> container name, sorted.
    pub fn hosts(&self, containers: &[Container]) -> BTreeMap<String, String> {
        let suffix = normalize(&self.cfg.suffix);
        containers
            .iter()
            .filter_map(|c| Some((format!("{}.{suffix}", c.host()?), c.name()?.to_string())))
            .collect()
    }

    pub fn rules(&self, hosts: &BTreeMap<String, String>) -> Vec<RewriteRule> {
        hosts
            .keys()
            .map(|h| RewriteRule {
                pattern: h.clone(),
                target: RewriteTarget::Answer {
                    ips: self.cfg.answer.clone(),
                    ttl: self.cfg.ttl,
                },
            })
            .collect()
    }

    pub async fn refresh(
        &self,
        sink: &RewriteSink,
        last_map: &mut Option<String>,
    ) -> Result<usize> {
        let res = self.fetch().await;
        match res {
            Ok(cs) => {
                let hosts = self.hosts(&cs);
                let rules = self.rules(&hosts);
                let n = rules.len();
                if let Some(c) = &self.cache
                    && let Err(e) = c.store(&rules)
                {
                    tracing::warn!(
                        "docker: writing snapshot cache {} failed: {e:#}",
                        c.path().display()
                    );
                }
                sink.publish(rules);
                self.statuses.ok(NAME, n);
                if let Some(out) = &self.cfg.caddy_map_out {
                    let snippet = caddy_map(&hosts);
                    if last_map.as_deref() != Some(snippet.as_str()) {
                        write_atomic(out, &snippet)
                            .with_context(|| format!("writing {}", out.display()))?;
                        *last_map = Some(snippet);
                    }
                }
                Ok(n)
            }
            Err(e) => {
                tracing::warn!("docker refresh failed, keeping last snapshot: {e:#}");
                self.statuses.failed(NAME, &e);
                Err(e)
            }
        }
    }
}

/// Caddy snippet: `map {host} {local_services} { host.suffix container ... }`.
pub fn caddy_map(hosts: &BTreeMap<String, String>) -> String {
    let mut s = String::from(
        "# Generated by warren docker provider. Do not edit.\nmap {host} {local_services} {\n",
    );
    for (h, c) in hosts {
        s.push_str(&format!("\t{h} {c}\n"));
    }
    s.push_str("\tdefault \"\"\n}\n");
    s
}

fn write_atomic(path: &Path, content: &str) -> Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl RewriteProvider for DockerProvider {
    fn name(&self) -> &str {
        NAME
    }
    fn run(self: Arc<Self>, sink: RewriteSink) -> BoxFuture<'static, Result<()>> {
        Box::pin(async move {
            let mut last_map = None;
            loop {
                let _ = self.refresh(&sink, &mut last_map).await;
                tokio::time::sleep(Duration::from_secs(self.cfg.refresh_secs.max(1))).await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_names() {
        let c = |n: &str, l: Option<&str>| Container {
            names: vec![format!("/{n}")],
            labels: l
                .map(|l| [(HOST_LABEL.to_string(), l.to_string())].into())
                .unwrap_or_default(),
        };
        assert_eq!(c("Jellyfin", None).host().as_deref(), Some("jellyfin"));
        assert_eq!(c("x", Some("media")).host().as_deref(), Some("media"));
        assert_eq!(c("bad_name", None).host(), None);
    }

    /// Serve one canned HTTP response on a temp unix socket, in small pieces.
    async fn fake_docker(resp: &'static str) -> std::path::PathBuf {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let p = std::env::temp_dir().join(format!(
            "warren-docker-{}-{}.sock",
            std::process::id(),
            rand_suffix()
        ));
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
            assert!(req.starts_with(b"GET /containers/json?x HTTP/1.1\r\n"));
            for c in resp.as_bytes().chunks(7) {
                s.write_all(c).await.unwrap();
                s.flush().await.unwrap();
            }
        });
        p
    }

    fn rand_suffix() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    }

    #[tokio::test]
    async fn chunked() {
        let p = fake_docker(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        )
        .await;
        assert_eq!(unix_get(&p, "/containers/json?x").await.unwrap(), "abcde");
        let _ = std::fs::remove_file(&p);
    }

    #[tokio::test]
    async fn content_length_and_errors() {
        let p = fake_docker("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]").await;
        assert_eq!(unix_get(&p, "/containers/json?x").await.unwrap(), "[]");
        let _ = std::fs::remove_file(&p);
        let p = fake_docker("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope").await;
        let e = unix_get(&p, "/containers/json?x")
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("404") && e.contains("nope"), "{e}");
        let _ = std::fs::remove_file(&p);
    }
}
