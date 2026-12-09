//! Docker provider: containers on a network -> `<name>.<suffix>` rewrites.
//!
//! Talks to the Docker Engine API over its unix socket (`GET /containers/json`
//! filtered by network). The host name is the `warren.host` label, otherwise the
//! container name lowercased. Optionally writes a Caddy `map` snippet.
//!
//! With `events` (default) the provider also follows `GET /events` (container type) and
//! refreshes immediately on start/stop/die/health_status, reconnecting with exponential
//! backoff; the `refresh_secs` poll stays as a fallback. Containers that currently have DNS
//! rules raise ntfy alerts (`alert_on`: die, unhealthy, gone) with a per-container cooldown.
//!
//! A missing socket (e.g. a node without Docker) is not an error storm: the provider logs one
//! warning, then retries quietly (debug) with capped exponential backoff ([`MISSING_BACKOFF_MAX`])
//! and resumes as soon as the socket appears.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use futures::future::BoxFuture;
use serde::Deserialize;
use tokio::net::UnixStream;

use super::ProviderStatuses;
use super::cache::{SnapshotCache, key_hash};
use warren_config::{DockerAlert, DockerConfig};
use warren_dns_data::rewrite::{
    RewriteProvider, RewriteRule, RewriteSink, RewriteTarget, normalize,
};

pub const NAME: &str = "docker";
pub const HOST_LABEL: &str = "warren.host";
/// First retry delay while the Docker socket does not exist.
pub const MISSING_BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Retry delay cap while the Docker socket does not exist.
pub const MISSING_BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Tracks a missing Docker socket: one warning per outage, capped exponential backoff.
#[derive(Debug, Default)]
pub struct MissingSocket {
    /// Next delay while missing; `None` while the socket is present.
    next: Option<Duration>,
}

impl MissingSocket {
    /// Socket is missing. Returns (first in this outage -> warn, delay before the next try).
    pub fn missing(&mut self) -> (bool, Duration) {
        let first = self.next.is_none();
        let d = self.next.unwrap_or(MISSING_BACKOFF_MIN);
        self.next = Some((d * 2).min(MISSING_BACKOFF_MAX));
        (first, d)
    }
    /// Socket is present. Returns whether it just came back.
    pub fn present(&mut self) -> bool {
        self.next.take().is_some()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Container {
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub network_settings: NetworkSettings,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetworkSettings {
    #[serde(default)]
    pub networks: BTreeMap<String, Endpoint>,
}

/// One container network attachment (`NetworkSettings.Networks.<name>`).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Endpoint {
    #[serde(rename = "NetworkID", default)]
    pub network_id: String,
    #[serde(rename = "IPAddress", default)]
    pub ip_address: String,
    #[serde(rename = "GlobalIPv6Address", default)]
    pub global_ipv6_address: String,
    #[serde(default)]
    pub gateway: String,
    #[serde(rename = "IPv6Gateway", default)]
    pub ipv6_gateway: String,
}

/// Who a client IP is on the Docker host: a container, or a bridge gateway (containers on a
/// bridge network NAT their DNS through it, so all of them appear as that one IP).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct Attribution {
    /// Display name: the container name, or `docker (bridge <network>)` for a gateway.
    pub name: String,
    /// `container` or `gateway`.
    pub kind: String,
    pub network: String,
    /// For gateways: containers behind it (sorted).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub containers: Vec<String>,
}

/// client IP -> attribution, from all containers (any network).
pub fn attribution(containers: &[Container]) -> BTreeMap<std::net::IpAddr, Attribution> {
    let mut m: BTreeMap<std::net::IpAddr, Attribution> = BTreeMap::new();
    for c in containers {
        let Some(name) = c.name() else { continue };
        for (net, ep) in &c.network_settings.networks {
            for ip in [&ep.ip_address, &ep.global_ipv6_address]
                .into_iter()
                .filter_map(|s| s.parse().ok())
            {
                m.insert(
                    ip,
                    Attribution {
                        name: name.to_string(),
                        kind: "container".into(),
                        network: net.clone(),
                        containers: vec![],
                    },
                );
            }
            for gw in [&ep.gateway, &ep.ipv6_gateway]
                .into_iter()
                .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
            {
                let e = m.entry(gw).or_insert_with(|| Attribution {
                    name: format!("docker (bridge {net})"),
                    kind: "gateway".into(),
                    network: net.clone(),
                    containers: vec![],
                });
                if e.kind == "gateway" {
                    e.containers.push(name.to_string());
                }
            }
        }
    }
    for a in m.values_mut() {
        a.containers.sort();
        a.containers.dedup();
    }
    m
}

/// Latest attribution map published by the docker provider (empty without it).
pub fn attributions() -> Arc<BTreeMap<std::net::IpAddr, Attribution>> {
    ATTRIBUTION.load_full()
}

static ATTRIBUTION: std::sync::LazyLock<
    arc_swap::ArcSwap<BTreeMap<std::net::IpAddr, Attribution>>,
> = std::sync::LazyLock::new(Default::default);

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
    /// Whether this container is attached to `network` (matched by network name or ID).
    pub fn on_network(&self, network: &str) -> bool {
        self.network_settings.networks.iter().any(|(name, ep)| {
            name == network || (!ep.network_id.is_empty() && ep.network_id == network)
        })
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

/// Alert hook: `(key, title, message)`. Defaults to [`warren_observability::alerts::fire`].
pub type AlertFn = Arc<dyn Fn(&str, &str, &str) + Send + Sync>;

/// One `/events` record (only the fields we use).
#[derive(Debug, Deserialize)]
pub struct Event {
    #[serde(rename = "Type", default)]
    pub typ: String,
    #[serde(rename = "Action", default)]
    pub action: String,
    #[serde(rename = "Actor", default)]
    pub actor: Actor,
}

#[derive(Debug, Default, Deserialize)]
pub struct Actor {
    #[serde(rename = "Attributes", default)]
    pub attributes: BTreeMap<String, String>,
}

/// Stream a newline-delimited JSON body from a unix-socket GET, calling `f` per line.
/// Returns when the server closes the stream (Ok) or on error.
pub async fn unix_stream_lines(socket: &Path, path: &str, mut f: impl FnMut(&str)) -> Result<()> {
    use http_body_util::{BodyExt, Empty};
    use hyper::body::Bytes;
    let s = UnixStream::connect(socket)
        .await
        .with_context(|| format!("connecting {}", socket.display()))?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s)).await?;
    let conn = tokio::spawn(conn);
    let req = hyper::Request::get(path)
        .header(http::header::HOST, "docker")
        .body(Empty::<Bytes>::new())?;
    let resp = sender
        .send_request(req)
        .await
        .with_context(|| format!("unix API {path}"))?;
    if resp.status() != http::StatusCode::OK {
        bail!("unix API {path}: {}", resp.status());
    }
    let mut body = resp.into_body();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame?.into_data() else {
            continue;
        };
        buf.extend_from_slice(&data);
        while let Some(i) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=i).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim();
            if !line.is_empty() {
                f(line);
            }
        }
        if buf.len() > 1 << 20 {
            bail!("event line too long");
        }
    }
    conn.abort();
    Ok(())
}

pub struct DockerProvider {
    cfg: DockerConfig,
    statuses: ProviderStatuses,
    cache: Option<SnapshotCache>,
    /// Woken by the events watcher to refresh now.
    wake: Arc<tokio::sync::Notify>,
    alert: AlertFn,
    /// container name -> fqdn from the last live refresh (None before the first one).
    known: Mutex<Option<BTreeMap<String, String>>>,
    /// alert key -> last sent.
    sent: Mutex<HashMap<String, Instant>>,
    /// Missing-socket state shared by the refresh loop and the events watcher.
    missing: Mutex<MissingSocket>,
}

impl DockerProvider {
    pub fn new(cfg: DockerConfig, statuses: ProviderStatuses) -> Self {
        Self {
            cfg,
            statuses,
            cache: None,
            wake: Arc::new(tokio::sync::Notify::new()),
            alert: Arc::new(|k, t, m| {
                warren_observability::alerts::fire(
                    k,
                    t,
                    m,
                    warren_observability::alerts::Priority::High,
                )
            }),
            known: Mutex::new(None),
            sent: Mutex::new(HashMap::new()),
            missing: Mutex::new(MissingSocket::default()),
        }
    }

    /// `None` if the socket exists (logging recovery once), else the delay before retrying.
    /// Warns once per outage; later retries log at debug.
    fn check_socket(&self) -> Option<Duration> {
        let sock = &self.cfg.socket;
        let mut m = self.missing.lock().unwrap();
        if sock.exists() {
            if m.present() {
                tracing::info!(
                    "docker socket {} appeared, provider resuming",
                    sock.display()
                );
            }
            return None;
        }
        let (first, d) = m.missing();
        if first {
            tracing::warn!(
                "docker socket not found, provider idle; will retry ({})",
                sock.display()
            );
            self.statuses.failed(
                NAME,
                &anyhow::anyhow!("docker socket {} not found", sock.display()),
            );
        } else {
            tracing::debug!(
                "docker socket {} still missing, retrying in {d:?}",
                sock.display()
            );
        }
        Some(d)
    }

    /// Replace the alert hook (tests).
    pub fn with_alert(mut self, f: AlertFn) -> Self {
        self.alert = f;
        self
    }

    /// Send an alert if enabled for `kind` and outside the cooldown window.
    fn raise(&self, kind: DockerAlert, container: &str, fqdn: &str) {
        if !self.cfg.alert_on.contains(&kind) {
            return;
        }
        let key = format!("docker:{kind:?}:{container}").to_lowercase();
        {
            let mut sent = self.sent.lock().unwrap();
            let cd = Duration::from_secs(self.cfg.alert_cooldown_secs);
            if sent.get(&key).is_some_and(|t| t.elapsed() < cd) {
                return;
            }
            sent.insert(key.clone(), Instant::now());
        }
        let (title, msg) = match kind {
            DockerAlert::Die => (
                format!("container {container} died"),
                format!("{fqdn} points at a container that died"),
            ),
            DockerAlert::Unhealthy => (
                format!("container {container} unhealthy"),
                format!("{fqdn} is served by an unhealthy container"),
            ),
            DockerAlert::Gone => (
                format!("{fqdn} stopped resolving"),
                format!("container {container} no longer on network; rule removed"),
            ),
        };
        tracing::warn!(container, fqdn, "docker alert: {title}");
        (self.alert)(&key, &title, &msg);
    }

    /// Handle one `/events` line. Returns whether a refresh should be triggered.
    pub fn on_event(&self, line: &str) -> bool {
        let Ok(ev) = serde_json::from_str::<Event>(line) else {
            return false;
        };
        if ev.typ == "network" {
            return matches!(ev.action.as_str(), "connect" | "disconnect");
        }
        if ev.typ != "container" {
            return false;
        }
        let name = ev
            .actor
            .attributes
            .get("name")
            .map(String::as_str)
            .unwrap_or("");
        let fqdn = self
            .known
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|k| k.get(name).cloned());
        match ev.action.as_str() {
            "die" => {
                if let Some(f) = &fqdn {
                    self.raise(DockerAlert::Die, name, f);
                }
                true
            }
            "start" | "stop" | "destroy" => true,
            a if a.starts_with("health_status") => {
                if a.ends_with("unhealthy")
                    && let Some(f) = &fqdn
                {
                    self.raise(DockerAlert::Unhealthy, name, f);
                }
                true
            }
            a if a.starts_with("network:") || a == "connect" || a == "disconnect" => true,
            _ => false,
        }
    }

    /// Follow `/events` forever: wake the refresh loop on relevant events, reconnect with
    /// exponential backoff (1s..60s, reset after a stream that delivered data).
    pub async fn watch_events(self: Arc<Self>) {
        let filter = serde_json::json!({ "type": ["container", "network"] }).to_string();
        let path = format!("/events?filters={}", urlencode(&filter));
        let mut backoff = Duration::from_secs(1);
        let mut missing_wait = MISSING_BACKOFF_MIN;
        loop {
            // Socket absent: wait quietly (the refresh loop owns the warning). The stream
            // backoff is untouched so reconnecting after the socket appears stays fast.
            if !self.cfg.socket.exists() {
                tracing::debug!("docker events: socket missing, retrying in {missing_wait:?}");
                tokio::time::sleep(missing_wait).await;
                missing_wait = (missing_wait * 2).min(MISSING_BACKOFF_MAX);
                continue;
            }
            missing_wait = MISSING_BACKOFF_MIN;
            let mut got = false;
            let res = unix_stream_lines(&self.cfg.socket, &path, |l| {
                got = true;
                if self.on_event(l) {
                    self.wake.notify_one();
                }
            })
            .await;
            if got {
                backoff = Duration::from_secs(1);
            }
            match res {
                Ok(()) => {
                    tracing::info!("docker events stream closed, reconnecting in {backoff:?}")
                }
                Err(e) => tracing::warn!(
                    "docker events stream failed, reconnecting in {backoff:?}: {e:#}"
                ),
            }
            // Catch up on anything missed while disconnected.
            self.wake.notify_one();
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(60));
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

    /// All running containers (any network), for client attribution.
    pub async fn fetch_all(&self) -> Result<Vec<Container>> {
        let body = tokio::time::timeout(
            Duration::from_secs(10),
            unix_get(&self.cfg.socket, "/containers/json"),
        )
        .await
        .context("docker API timeout")??;
        serde_json::from_str(&body).context("decoding container list")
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
                view: Default::default(),
            })
            .collect()
    }

    pub async fn refresh(
        &self,
        sink: &RewriteSink,
        last_map: &mut Option<String>,
    ) -> Result<usize> {
        match self.fetch_all().await {
            Ok(all) => {
                ATTRIBUTION.store(Arc::new(attribution(&all)));
                let cs: Vec<Container> = all
                    .into_iter()
                    .filter(|c| c.on_network(&self.cfg.network))
                    .collect();
                let hosts = self.hosts(&cs);
                let by_name: BTreeMap<String, String> =
                    hosts.iter().map(|(h, c)| (c.clone(), h.clone())).collect();
                let prev = self.known.lock().unwrap().replace(by_name.clone());
                for (c, h) in prev.iter().flatten() {
                    if by_name.get(c) != Some(h) && !hosts.contains_key(h) {
                        self.raise(DockerAlert::Gone, c, h);
                    }
                }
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
                        if let Err(e) = write_atomic(out, &snippet)
                            .with_context(|| format!("writing {}", out.display()))
                        {
                            tracing::warn!(
                                "docker: writing caddy_map_out {} failed: {e:#}",
                                out.display()
                            );
                            return Err(e);
                        }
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
            // Aborted with the provider task (the guard drops when `run` is cancelled).
            struct Abort(Option<tokio::task::JoinHandle<()>>);
            impl Drop for Abort {
                fn drop(&mut self) {
                    if let Some(h) = &self.0 {
                        h.abort();
                    }
                }
            }
            let _watcher = Abort(
                self.cfg
                    .events
                    .then(|| tokio::spawn(self.clone().watch_events())),
            );
            loop {
                if let Some(d) = self.check_socket() {
                    tokio::select! {
                        _ = tokio::time::sleep(d) => {}
                        _ = self.wake.notified() => {}
                    }
                    continue;
                }
                if let Err(e) = self.refresh(&sink, &mut last_map).await {
                    tracing::debug!("docker refresh cycle error: {e:#}");
                }
                let poll = tokio::time::sleep(Duration::from_secs(self.cfg.refresh_secs.max(1)));
                tokio::select! {
                    _ = poll => {}
                    _ = self.wake.notified() => {
                        // Debounce bursts (stop+die+destroy arrive together).
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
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
            network_settings: Default::default(),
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

    /// Fake Docker daemon: `/containers/json` returns `containers` (mutable), `/events`
    /// connections pop the next scripted stream (lines sent with delays, then close).
    struct FakeDaemon {
        path: std::path::PathBuf,
        containers: Arc<Mutex<String>>,
        events_conns: Arc<std::sync::atomic::AtomicUsize>,
        streams: tokio::sync::mpsc::UnboundedSender<Vec<String>>,
    }

    async fn fake_daemon() -> FakeDaemon {
        let path = std::env::temp_dir().join(format!(
            "warren-dev-{}-{}.sock",
            std::process::id(),
            rand_suffix()
        ));
        fake_daemon_at(path).await
    }

    async fn fake_daemon_at(path: std::path::PathBuf) -> FakeDaemon {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = std::fs::remove_file(&path);
        let l = tokio::net::UnixListener::bind(&path).unwrap();
        let containers = Arc::new(Mutex::new("[]".to_string()));
        let events_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<String>>();
        let rx = Arc::new(tokio::sync::Mutex::new(rx));
        let (c2, e2) = (containers.clone(), events_conns.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                let (c2, e2, rx) = (c2.clone(), e2.clone(), rx.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut req = Vec::new();
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = s.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&buf[..n]);
                    }
                    if req.starts_with(b"GET /events?") {
                        e2.fetch_add(1, Ordering::SeqCst);
                        let lines = rx.lock().await.recv().await.unwrap_or_default();
                        s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await
                            .unwrap();
                        for l in lines {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            let l = format!("{l}\n");
                            // Split each event across two chunks to exercise line buffering.
                            let (a, b) = l.split_at(l.len() / 2);
                            for part in [a, b] {
                                s.write_all(format!("{:x}\r\n{part}\r\n", part.len()).as_bytes())
                                    .await
                                    .unwrap();
                            }
                        }
                        let _ = s.write_all(b"0\r\n\r\n").await;
                    } else {
                        let body = c2.lock().unwrap().clone();
                        let r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        s.write_all(r.as_bytes()).await.unwrap();
                    }
                });
            }
        });
        FakeDaemon {
            path,
            containers,
            events_conns,
            streams: tx,
        }
    }

    fn ev(action: &str, name: &str) -> String {
        serde_json::json!({"Type": "container", "Action": action, "Actor": {"ID": "x", "Attributes": {"name": name}}}).to_string()
    }

    async fn until(mut f: impl FnMut() -> bool) {
        for _ in 0..200 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("condition not reached");
    }

    #[tokio::test]
    async fn events_refresh_alert_cooldown_and_reconnect() {
        use std::sync::atomic::Ordering;
        let d = fake_daemon().await;
        *d.containers.lock().unwrap() = r#"[{"Names":["/jellyfin"],"NetworkSettings":{"Networks":{"shipyard":{}}}},{"Names":["/sonarr"],"NetworkSettings":{"Networks":{"shipyard":{}}}}]"#.into();
        let alerts: Arc<Mutex<Vec<String>>> = Default::default();
        let a2 = alerts.clone();
        let cfg = DockerConfig {
            socket: d.path.clone(),
            refresh_secs: 3600, // polling effectively off: only events refresh
            alert_on: vec![DockerAlert::Die, DockerAlert::Unhealthy, DockerAlert::Gone],
            alert_cooldown_secs: 3600,
            ..Default::default()
        };
        let prov = DockerProvider::new(cfg, ProviderStatuses::default()).with_alert(Arc::new(
            move |k, _t, _m| a2.lock().unwrap().push(k.to_string()),
        ));
        let store = warren_dns_data::rewrite::RewriteStore::default();
        let h = store.spawn(Arc::new(prov));
        until(|| store.lookup("sonarr.asdf.cafe").is_some()).await;

        // sonarr dies and disappears; jellyfin goes unhealthy twice (cooldown) and dies twice.
        *d.containers.lock().unwrap() =
            r#"[{"Names":["/jellyfin"],"NetworkSettings":{"Networks":{"shipyard":{}}}}]"#.into();
        d.streams
            .send(vec![
                ev("health_status: unhealthy", "jellyfin"),
                ev("health_status: unhealthy", "jellyfin"),
                ev("die", "sonarr"),
                ev("die", "sonarr"),
                ev("exec_start: sh", "jellyfin"),
                r#"{"Type":"image","Action":"pull"}"#.into(),
                "not json".into(),
            ])
            .unwrap();
        until(|| store.lookup("sonarr.asdf.cafe").is_none()).await;
        assert!(store.lookup("jellyfin.asdf.cafe").is_some());
        until(|| alerts.lock().unwrap().len() >= 3).await;
        let mut got = alerts.lock().unwrap().clone();
        got.sort();
        assert_eq!(
            got,
            vec![
                "docker:die:sonarr",
                "docker:gone:sonarr",
                "docker:unhealthy:jellyfin"
            ]
        );

        // Stream closed -> reconnect with backoff; new stream still drives refreshes.
        until(|| d.events_conns.load(Ordering::SeqCst) >= 2).await;
        tokio::time::sleep(Duration::from_millis(400)).await; // let the catch-up refresh settle
        *d.containers.lock().unwrap() = r#"[{"Names":["/jellyfin"],"NetworkSettings":{"Networks":{"shipyard":{}}}},{"Names":["/radarr"],"NetworkSettings":{"Networks":{"shipyard":{"IPAddress":"172.29.0.9","Gateway":"172.29.0.1"}}}}]"#.into();
        d.streams.send(vec![ev("start", "radarr")]).unwrap();
        until(|| store.lookup("radarr.asdf.cafe").is_some()).await;
        // Refresh also publishes client attribution (from the unfiltered container list).
        until(|| {
            attributions()
                .get(&"172.29.0.1".parse().unwrap())
                .is_some_and(|a| a.containers == ["radarr"])
        })
        .await;
        // Unknown container (no DNS rule) dying does not alert.
        assert!(!alerts.lock().unwrap().iter().any(|k| k.contains("radarr")));
        h.abort();
        let _ = std::fs::remove_file(&d.path);
    }

    #[test]
    fn attribution_maps_containers_and_bridge_gateways() {
        let cs: Vec<Container> = serde_json::from_str(r#"[
            {"Names":["/sonarr"],"NetworkSettings":{"Networks":{"shipyard":{"IPAddress":"172.19.0.5","Gateway":"172.19.0.1"}}}},
            {"Names":["/radarr"],"NetworkSettings":{"Networks":{"shipyard":{"IPAddress":"172.19.0.6","Gateway":"172.19.0.1","GlobalIPv6Address":"fd00::6"}}}},
            {"Names":["/host"],"NetworkSettings":{"Networks":{"host":{"IPAddress":"","Gateway":""}}}}
        ]"#).unwrap();
        let m = attribution(&cs);
        let gw = &m[&"172.19.0.1".parse().unwrap()];
        assert_eq!(gw.name, "docker (bridge shipyard)");
        assert_eq!(gw.kind, "gateway");
        assert_eq!(gw.containers, vec!["radarr", "sonarr"]);
        assert_eq!(m[&"172.19.0.5".parse().unwrap()].name, "sonarr");
        assert_eq!(m[&"fd00::6".parse().unwrap()].kind, "container");
        assert_eq!(m.len(), 4, "host-network container contributes nothing");
    }

    #[test]
    fn alert_filter_respects_alert_on() {
        let alerts: Arc<Mutex<Vec<String>>> = Default::default();
        let a2 = alerts.clone();
        let cfg = DockerConfig {
            alert_on: vec![DockerAlert::Unhealthy],
            ..Default::default()
        };
        let p = DockerProvider::new(cfg, ProviderStatuses::default()).with_alert(Arc::new(
            move |k, _t, _m| a2.lock().unwrap().push(k.to_string()),
        ));
        *p.known.lock().unwrap() = Some([("web".to_string(), "web.asdf.cafe".to_string())].into());
        assert!(p.on_event(&ev("die", "web")));
        assert!(p.on_event(&ev("health_status: healthy", "web")));
        assert!(!p.on_event(&ev("exec_create", "web")));
        assert!(alerts.lock().unwrap().is_empty());
        assert!(p.on_event(&ev("health_status: unhealthy", "web")));
        assert_eq!(*alerts.lock().unwrap(), vec!["docker:unhealthy:web"]);
    }

    #[test]
    fn missing_socket_warns_once_and_backs_off_capped() {
        let mut m = MissingSocket::default();
        assert!(!m.present(), "present with no outage is not a recovery");
        let (first, d) = m.missing();
        assert!(first);
        assert_eq!(d, MISSING_BACKOFF_MIN);
        let mut delays = vec![d];
        for _ in 0..20 {
            let (first, d) = m.missing();
            assert!(!first, "only the first miss of an outage warns");
            delays.push(d);
        }
        assert_eq!(delays[1], Duration::from_secs(2));
        assert!(delays.windows(2).all(|w| w[1] >= w[0]));
        assert_eq!(*delays.last().unwrap(), MISSING_BACKOFF_MAX);
        assert!(delays.iter().all(|d| *d <= MISSING_BACKOFF_MAX));
        // Recovery resets: the next outage warns again from the minimum delay.
        assert!(m.present());
        assert!(!m.present());
        assert_eq!(m.missing(), (true, MISSING_BACKOFF_MIN));
    }

    /// No socket: the provider stays idle (status error, no rules, no fetch attempts spam),
    /// then picks containers up once a daemon appears at the path.
    #[tokio::test]
    async fn missing_socket_idles_then_resumes() {
        let path = std::env::temp_dir().join(format!(
            "warren-missing-{}-{}.sock",
            std::process::id(),
            rand_suffix()
        ));
        let _ = std::fs::remove_file(&path);
        let statuses = ProviderStatuses::default();
        let cfg = DockerConfig {
            socket: path.clone(),
            refresh_secs: 3600,
            events: false,
            ..Default::default()
        };
        let prov = Arc::new(DockerProvider::new(cfg, statuses.clone()));
        let store = warren_dns_data::rewrite::RewriteStore::default();
        let h = store.spawn(prov.clone());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            prov.missing.lock().unwrap().next.is_some(),
            "outage recorded"
        );
        assert!(store.lookup("web.asdf.cafe").is_none());

        // Daemon appears at the configured path; the next retry (1s) resumes normal refresh.
        let d = fake_daemon_at(path.clone()).await;
        *d.containers.lock().unwrap() =
            r#"[{"Names":["/web"],"NetworkSettings":{"Networks":{"shipyard":{}}}}]"#.into();
        until(|| store.lookup("web.asdf.cafe").is_some()).await;
        assert!(
            prov.missing.lock().unwrap().next.is_none(),
            "recovery clears outage"
        );
        h.abort();
        let _ = std::fs::remove_file(&path);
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

    #[test]
    fn on_event_handles_network_connect_and_disconnect() {
        let p = DockerProvider::new(DockerConfig::default(), ProviderStatuses::default());
        assert!(p.on_event(
            r#"{"Type":"network","Action":"connect","Actor":{"Attributes":{"name":"shipyard"}}}"#
        ));
        assert!(p.on_event(
            r#"{"Type":"network","Action":"disconnect","Actor":{"Attributes":{"name":"shipyard"}}}"#
        ));
        assert!(!p.on_event(
            r#"{"Type":"network","Action":"create","Actor":{"Attributes":{"name":"shipyard"}}}"#
        ));
    }

    #[tokio::test]
    async fn refresh_filters_network_in_memory_and_keeps_all_attributions() {
        let d = fake_daemon().await;
        *d.containers.lock().unwrap() = r#"[
            {"Names":["/web"],"NetworkSettings":{"Networks":{"shipyard":{"IPAddress":"172.30.0.2","Gateway":"172.30.0.1"}}}},
            {"Names":["/other"],"NetworkSettings":{"Networks":{"bridge":{"IPAddress":"172.31.0.2","Gateway":"172.31.0.1"}}}}
        ]"#
        .into();
        let cfg = DockerConfig {
            socket: d.path.clone(),
            network: "shipyard".into(),
            events: false,
            ..Default::default()
        };
        let prov = DockerProvider::new(cfg, ProviderStatuses::default());
        let all = prov.fetch_all().await.unwrap();
        let attrs = attribution(&all);
        assert_eq!(
            attrs
                .get(&"172.31.0.2".parse().unwrap())
                .map(|a| a.name.as_str()),
            Some("other")
        );
        let store = warren_dns_data::rewrite::RewriteStore::default();
        let sink = store.sink(NAME);
        let mut last_map = None;
        let n = prov.refresh(&sink, &mut last_map).await.unwrap();
        assert_eq!(n, 1);
        assert!(store.lookup("web.asdf.cafe").is_some());
        assert!(store.lookup("other.asdf.cafe").is_none());
        let _ = std::fs::remove_file(&d.path);
    }
}
