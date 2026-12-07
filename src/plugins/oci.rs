//! Minimal anonymous OCI pull for single-layer wasm artifacts (ghcr.io and other
//! registries using the standard bearer-token challenge).
//!
//! The layer is chosen by media type (`application/wasm`,
//! `application/vnd.wasm.content.layer.v1+wasm`, `application/vnd.bytecodealliance.wasm.component.layer.v0+wasm`),
//! falling back to the only layer. Its bytes are verified against the manifest digest and,
//! when given, the caller's sha256 pin, then stored at `state_dir/plugins/store/<sha256>.wasm`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use sha2::{Digest, Sha256};

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json";
const TOKEN_MAX: u64 = 64 << 10;
const WASM_TYPES: &[&str] = &[
    "application/wasm",
    "application/vnd.wasm.content.layer.v1+wasm",
    "application/vnd.bytecodealliance.wasm.component.layer.v0+wasm",
];

/// Validate a 64-char ASCII hex SHA-256 digest and return its lowercase form.
pub fn validate_sha256(sha: &str) -> Result<String> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid sha256 digest (expected 64 hex chars)");
    }
    Ok(sha.to_ascii_lowercase())
}

/// Checked [`store_path`] that rejects malformed digests (preventing path traversal).
pub fn try_store_path(state_dir: &Path, sha: &str) -> Result<PathBuf> {
    let clean = validate_sha256(sha)?;
    Ok(state_dir
        .join("plugins")
        .join("store")
        .join(format!("{clean}.wasm")))
}

pub fn store_path(state_dir: &Path, sha: &str) -> PathBuf {
    try_store_path(state_dir, sha).expect("store_path requires a 64-char hex sha256")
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

fn registry_host(registry: &str) -> &str {
    if let Some(rest) = registry.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let after = &rest[end + 1..];
            if after.is_empty()
                || after
                    .strip_prefix(':')
                    .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
            {
                return &registry[..=end + 1];
            }
        }
        return registry;
    }
    match registry.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => registry,
    }
}

fn scheme(registry: &str) -> &'static str {
    let host = registry_host(registry);
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]" {
        "http"
    } else {
        "https"
    }
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_documentation()
                // Shared address space / CGNAT 100.64.0.0/10 (RFC 6598).
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // ULA fc00::/7.
                || (seg0 & 0xfe00) == 0xfc00
                // Link-local fe80::/10.
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn validate_realm_url(url: &reqwest::Url, allow_http_loopback: bool) -> Result<()> {
    let Some(raw_host) = url.host_str() else {
        bail!("auth realm missing host");
    };
    let host_unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    let parsed_ip = host_unbracketed.parse::<IpAddr>().ok();
    let realm_is_loopback = match parsed_ip {
        Some(ip) => ip.is_loopback(),
        None => host_unbracketed
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost"),
    };
    match url.scheme() {
        "https" => {}
        "http" if allow_http_loopback && realm_is_loopback => {}
        s => bail!("auth realm uses disallowed scheme {s:?}"),
    }
    if !allow_http_loopback {
        if let Some(ip) = parsed_ip {
            if is_forbidden_ip(ip) {
                bail!("auth realm points at disallowed IP {ip}");
            }
        } else {
            let norm = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();
            if norm == "localhost" || norm.ends_with(".localhost") {
                bail!("auth realm points at loopback host {raw_host:?}");
            }
        }
    }
    Ok(())
}

struct Client {
    http: reqwest::Client,
    token: Option<String>,
    allow_http_loopback: bool,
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
        validate_realm_url(&url, self.allow_http_loopback)?;
        let resp = self.http.get(url).send().await?;
        if !resp.status().is_success() {
            bail!("anonymous token request: HTTP {}", resp.status());
        }
        let body = read_capped(resp, TOKEN_MAX, "auth token response").await?;
        let v: Value = serde_json::from_slice(&body).context("token response is not JSON")?;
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
    let pin = pin.map(validate_sha256).transpose()?;
    if let Some(p) = &pin {
        let dest = try_store_path(state_dir, p)?;
        if dest.exists() {
            let b = tokio::fs::read(&dest).await?;
            if hex::encode(Sha256::digest(&b)).eq_ignore_ascii_case(p) {
                return Ok((p.clone(), dest));
            }
        }
    }
    let r = parse(reference)?;
    let reg_scheme = scheme(&r.registry);
    let base = format!("{reg_scheme}://{}/v2/{}", r.registry, r.repo);
    let http = reqwest::Client::builder()
        .user_agent(concat!("warren/", env!("CARGO_PKG_VERSION")))
        .timeout(limits.timeout)
        .build()?;
    const MANIFEST_MAX: u64 = 1 << 20;
    let mut c = Client {
        http,
        token: None,
        allow_http_loopback: reg_scheme == "http",
    };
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
    let want = validate_sha256(
        digest
            .strip_prefix("sha256:")
            .context("only sha256 digests are supported")?,
    )
    .context("manifest layer digest")?;
    if let Some(p) = &pin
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
    let dest = try_store_path(state_dir, &got)?;
    let dir = dest.parent().expect("store dir");
    tokio::fs::create_dir_all(dir)
        .await
        .with_context(|| format!("creating {}", dir.display()))?;
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{got}.{}.{seq}.tmp", std::process::id()));
    if let Err(e) = tokio::fs::write(&tmp, &bytes).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.into());
    }
    if let Err(e) = tokio::fs::rename(&tmp, &dest).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.into());
    }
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

    #[test]
    fn scheme_only_allows_http_for_exact_loopback_hosts() {
        assert_eq!(scheme("localhost"), "http");
        assert_eq!(scheme("LOCALHOST:5000"), "http");
        assert_eq!(scheme("127.0.0.1"), "http");
        assert_eq!(scheme("127.0.0.1:5000"), "http");
        assert_eq!(scheme("[::1]"), "http");
        assert_eq!(scheme("[::1]:5000"), "http");
        // Subdomain / lookalike hosts must never downgrade to HTTP.
        assert_eq!(scheme("localhost.evil.com"), "https");
        assert_eq!(scheme("localhost.evil.com:5000"), "https");
        assert_eq!(scheme("127.0.0.1.nip.io"), "https");
        assert_eq!(scheme("127.0.0.1.nip.io:5000"), "https");
        assert_eq!(scheme("[::1].evil.com"), "https");
        assert_eq!(scheme("ghcr.io"), "https");
    }

    #[test]
    fn realm_url_validation_blocks_ssrf_and_http_downgrade() {
        let ok = |u: &str, loopback_reg: bool| {
            validate_realm_url(&reqwest::Url::parse(u).unwrap(), loopback_reg)
        };
        assert!(ok("https://ghcr.io/token", false).is_ok());
        // Non-loopback registry rejects HTTP and private/loopback/metadata targets.
        assert!(ok("http://ghcr.io/token", false).is_err());
        assert!(ok("http://127.0.0.1:5000/token", false).is_err());
        assert!(ok("https://127.0.0.1/token", false).is_err());
        assert!(ok("https://localhost/token", false).is_err());
        assert!(ok("https://sub.localhost/token", false).is_err());
        assert!(ok("https://169.254.169.254/latest/meta-data/", false).is_err());
        assert!(ok("https://10.0.0.1/token", false).is_err());
        assert!(ok("https://192.168.1.1/token", false).is_err());
        assert!(ok("https://100.64.0.1/token", false).is_err());
        assert!(ok("https://[::1]/token", false).is_err());
        assert!(ok("https://[fe80::1]/token", false).is_err());
        assert!(ok("https://[fc00::1]/token", false).is_err());
        assert!(ok("https://[::ffff:169.254.169.254]/token", false).is_err());
        // Loopback registry may talk HTTP to loopback realm, but not to non-loopback HTTP.
        assert!(ok("http://127.0.0.1:5000/token", true).is_ok());
        assert!(ok("http://localhost:5000/token", true).is_ok());
        assert!(ok("http://[::1]:5000/token", true).is_ok());
        assert!(ok("http://169.254.169.254/token", true).is_err());
        assert!(ok("http://example.com/token", true).is_err());
    }

    #[test]
    fn sha256_validation_rejects_traversal() {
        let valid = "A".repeat(64);
        assert_eq!(validate_sha256(&valid).unwrap(), "a".repeat(64));
        assert!(try_store_path(Path::new("/tmp/s"), &valid).is_ok());
        assert!(try_store_path(Path::new("/tmp/s"), "../etc/passwd").is_err());
        assert!(try_store_path(Path::new("/tmp/s"), &"g".repeat(64)).is_err());
        assert!(try_store_path(Path::new("/tmp/s"), "deadbeef").is_err());
    }
}
