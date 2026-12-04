//! Minimal anonymous OCI pull for single-layer wasm artifacts (ghcr.io and other
//! registries using the standard bearer-token challenge).
//!
//! The layer is chosen by media type (`application/wasm`,
//! `application/vnd.wasm.content.layer.v1+wasm`, `application/vnd.bytecodealliance.wasm.component.layer.v0+wasm`),
//! falling back to the only layer. Its bytes are verified against the manifest digest and,
//! when given, the caller's sha256 pin, then stored at `state_dir/plugins/store/<sha256>.wasm`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use sha2::{Digest, Sha256};

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json";
const WASM_TYPES: &[&str] = &[
    "application/wasm",
    "application/vnd.wasm.content.layer.v1+wasm",
    "application/vnd.bytecodealliance.wasm.component.layer.v0+wasm",
];

pub fn store_path(state_dir: &Path, sha: &str) -> PathBuf {
    state_dir
        .join("plugins")
        .join("store")
        .join(format!("{}.wasm", sha.to_ascii_lowercase()))
}

/// Parsed `registry/repo[:tag|@sha256:...]`.
#[derive(Debug, PartialEq)]
pub struct Reference {
    pub registry: String,
    pub repo: String,
    pub reference: String,
}

pub fn parse(r: &str) -> Result<Reference> {
    let r = r.strip_prefix("oci://").unwrap_or(r);
    let (registry, rest) = r
        .split_once('/')
        .context("reference must be registry/repository[:tag]")?;
    if !registry.contains('.') && !registry.contains(':') && registry != "localhost" {
        bail!("reference must start with a registry host (e.g. ghcr.io/...)");
    }
    let (repo, reference) = if let Some((repo, d)) = rest.split_once('@') {
        (repo, d.to_string())
    } else {
        match rest.rsplit_once(':') {
            Some((repo, tag)) if !tag.contains('/') => (repo, tag.to_string()),
            _ => (rest, "latest".to_string()),
        }
    };
    if repo.is_empty() || reference.is_empty() {
        bail!("invalid reference {r}");
    }
    Ok(Reference {
        registry: registry.to_string(),
        repo: repo.to_string(),
        reference,
    })
}

fn scheme(registry: &str) -> &'static str {
    if registry.starts_with("localhost") || registry.starts_with("127.0.0.1") {
        "http"
    } else {
        "https"
    }
}

struct Client {
    http: reqwest::Client,
    token: Option<String>,
}

impl Client {
    async fn get(&mut self, url: &str, accept: &str) -> Result<reqwest::Response> {
        for attempt in 0..2 {
            let mut req = self.http.get(url).header("Accept", accept);
            if let Some(t) = &self.token {
                req = req.bearer_auth(t);
            }
            let resp = req.send().await.with_context(|| format!("GET {url}"))?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let chal = resp
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                self.token = Some(self.anon_token(&chal).await?);
                continue;
            }
            if !resp.status().is_success() {
                bail!("GET {url}: HTTP {}", resp.status());
            }
            return Ok(resp);
        }
        unreachable!()
    }

    async fn anon_token(&self, challenge: &str) -> Result<String> {
        let rest = challenge
            .strip_prefix("Bearer ")
            .ok_or_else(|| anyhow!("registry requires unsupported auth: {challenge:?}"))?;
        let mut realm = None;
        let mut q = vec![];
        for part in rest.split(',') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            let v = v.trim_matches('"');
            if k == "realm" {
                realm = Some(v.to_string());
            } else {
                q.push((k.to_string(), v.to_string()));
            }
        }
        let realm = realm.context("auth challenge without realm")?;
        let url = reqwest::Url::parse_with_params(&realm, &q).context("bad auth realm")?;
        let resp = self.http.get(url).send().await?;
        if !resp.status().is_success() {
            bail!("anonymous token request: HTTP {}", resp.status());
        }
        let v: Value =
            serde_json::from_slice(&resp.bytes().await?).context("token response is not JSON")?;
        v.get("token")
            .or_else(|| v.get("access_token"))
            .and_then(Value::as_str)
            .map(String::from)
            .context("token response without token")
    }
}

/// Size / time caps for a pull (the API uses the `api.plugin_*` settings).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Max module (layer) size in bytes; manifests are capped at 1 MiB.
    pub max_bytes: u64,
    /// Total time for the whole pull.
    pub timeout: std::time::Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 256 << 20,
            timeout: std::time::Duration::from_secs(120),
        }
    }
}

/// Pull `reference`, verify, store. Returns (sha256, stored path).
pub async fn pull(
    reference: &str,
    pin: Option<&str>,
    state_dir: &Path,
) -> Result<(String, PathBuf)> {
    pull_limited(reference, pin, state_dir, Limits::default()).await
}

/// Read a response body, refusing more than `max` bytes (checked against
/// `Content-Length` first, then while streaming).
async fn read_capped(mut resp: reqwest::Response, max: u64, what: &str) -> Result<Vec<u8>> {
    if resp.content_length().is_some_and(|n| n > max) {
        bail!("{what} is larger than the {max} byte limit");
    }
    let mut out = Vec::new();
    while let Some(c) = resp.chunk().await? {
        out.extend_from_slice(&c);
        if out.len() as u64 > max {
            bail!("{what} is larger than the {max} byte limit");
        }
    }
    Ok(out)
}

/// [`pull`] with size and time limits.
pub async fn pull_limited(
    reference: &str,
    pin: Option<&str>,
    state_dir: &Path,
    limits: Limits,
) -> Result<(String, PathBuf)> {
    match tokio::time::timeout(
        limits.timeout,
        pull_inner(reference, pin, state_dir, limits),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => bail!(
            "pull of {reference} timed out after {} s",
            limits.timeout.as_secs()
        ),
    }
}

async fn pull_inner(
    reference: &str,
    pin: Option<&str>,
    state_dir: &Path,
    limits: Limits,
) -> Result<(String, PathBuf)> {
    if let Some(p) = pin {
        let dest = store_path(state_dir, p);
        if dest.exists() {
            let b = tokio::fs::read(&dest).await?;
            if hex::encode(Sha256::digest(&b)).eq_ignore_ascii_case(p) {
                return Ok((p.to_ascii_lowercase(), dest));
            }
        }
    }
    let r = parse(reference)?;
    let base = format!("{}://{}/v2/{}", scheme(&r.registry), r.registry, r.repo);
    let http = reqwest::Client::builder()
        .user_agent(concat!("warren/", env!("CARGO_PKG_VERSION")))
        .timeout(limits.timeout)
        .build()?;
    const MANIFEST_MAX: u64 = 1 << 20;
    let mut c = Client { http, token: None };
    let resp = c
        .get(
            &format!("{base}/manifests/{}", r.reference),
            MANIFEST_ACCEPT,
        )
        .await?;
    let mut manifest: Value =
        serde_json::from_slice(&read_capped(resp, MANIFEST_MAX, "manifest").await?)
            .context("manifest is not JSON")?;
    if let Some(ms) = manifest.get("manifests").and_then(Value::as_array) {
        // Index: wasm artifacts are platform independent, take the first entry.
        let d = ms
            .first()
            .and_then(|m| m["digest"].as_str())
            .context("empty image index")?
            .to_string();
        let resp = c
            .get(&format!("{base}/manifests/{d}"), MANIFEST_ACCEPT)
            .await?;
        manifest = serde_json::from_slice(&read_capped(resp, MANIFEST_MAX, "manifest").await?)
            .context("manifest is not JSON")?;
    }
    let layers = manifest["layers"]
        .as_array()
        .context("manifest has no layers")?;
    let layer = layers
        .iter()
        .find(|l| {
            l["mediaType"]
                .as_str()
                .is_some_and(|t| WASM_TYPES.contains(&t))
        })
        .or(if layers.len() == 1 {
            layers.first()
        } else {
            None
        })
        .context("no wasm layer in manifest")?;
    let digest = layer["digest"].as_str().context("layer without digest")?;
    let want = digest
        .strip_prefix("sha256:")
        .context("only sha256 digests are supported")?
        .to_ascii_lowercase();
    if let Some(p) = pin
        && !p.eq_ignore_ascii_case(&want)
    {
        bail!("sha256 pin mismatch: pinned {p}, registry has {want}");
    }
    if layer["size"].as_u64().is_some_and(|n| n > limits.max_bytes) {
        bail!(
            "module is {} bytes, over the {} byte limit",
            layer["size"],
            limits.max_bytes
        );
    }
    let bytes = read_capped(
        c.get(&format!("{base}/blobs/{digest}"), "*/*").await?,
        limits.max_bytes,
        "module",
    )
    .await?;
    let got = hex::encode(Sha256::digest(&bytes));
    if got != want {
        bail!("blob digest mismatch: manifest {want}, downloaded {got}");
    }
    if !bytes.starts_with(b"\0asm") {
        bail!("layer is not a wasm module");
    }
    let dest = store_path(state_dir, &got);
    let dir = dest.parent().expect("store dir");
    tokio::fs::create_dir_all(dir)
        .await
        .with_context(|| format!("creating {}", dir.display()))?;
    let tmp = dir.join(format!(".{got}.tmp"));
    tokio::fs::write(&tmp, &bytes).await?;
    tokio::fs::rename(&tmp, &dest).await?;
    Ok((got, dest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_refs() {
        let r = parse("ghcr.io/abs3ntdev/warren-plugin-pangolin:0.2.0").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repo.as_str(), r.reference.as_str()),
            ("ghcr.io", "abs3ntdev/warren-plugin-pangolin", "0.2.0")
        );
        assert_eq!(parse("ghcr.io/a/b").unwrap().reference, "latest");
        assert_eq!(
            parse("oci://localhost:5000/a/b@sha256:ab")
                .unwrap()
                .reference,
            "sha256:ab"
        );
        assert_eq!(
            parse("localhost:5000/a/b:1").unwrap().registry,
            "localhost:5000"
        );
        assert!(parse("abs3ntdev/x:1").is_err());
    }
}
