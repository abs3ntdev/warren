//! Network listeners (UDP/TCP DNS, HTTP health), background jobs and lifecycle.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::blocking;
use crate::config::Config;
use crate::control;
use crate::pipeline::Resolver;

pub struct Server {
    pub resolver: Resolver,
    pub config_path: Option<PathBuf>,
    pub started: Instant,
    pub dns_addrs: Vec<SocketAddr>,
    pub http_addr: Option<SocketAddr>,
    /// Bound DoT / DoH / DoQ listeners (empty without `server.tls`).
    pub tls_addrs: crate::tls_listen::Bound,
    /// Dynamic rewrite provider health (Pangolin, Docker).
    pub providers: crate::providers::ProviderStatuses,
    /// WASM plugins (rule providers), hot reloaded with the config.
    pub plugins: crate::plugins::PluginManager,
    /// Peer config sync (`cluster.sync`).
    pub sync: crate::config_sync::ConfigSync,
    shutdown: watch::Sender<bool>,
    /// Wake the persistence loop on reload so interval changes do not wait out the old timer.
    cache_reconfigured: tokio::sync::Notify,
    tasks: tokio::sync::Mutex<JoinSet<()>>,
}

impl Server {
    fn cache_file(cfg: &Config) -> PathBuf {
        cfg.server.state_dir.join("cache.bin")
    }

    /// Last keepalived state reported via `notify-state`, restored at startup.
    pub fn vrrp_file(cfg: &Config) -> PathBuf {
        cfg.server.state_dir.join("vrrp_state.json")
    }

    /// Bind all listeners and start background jobs.
    pub async fn start(cfg: Config, config_path: Option<PathBuf>) -> Result<Arc<Self>> {
        let resolver = Resolver::new(&cfg)?;
        if let Some(st) = crate::metrics::global().vrrp_state_restore(&Self::vrrp_file(&cfg)) {
            tracing::info!("restored last VRRP state {st}");
        }
        let temp_file = cfg.server.state_dir.join("temp_rules.json");
        match resolver.temp_rules().attach(&temp_file) {
            Ok(n) => tracing::info!("restored {n} temp rules"),
            Err(e) => tracing::warn!(
                "temp rules not restored from {}: {e:#}",
                temp_file.display()
            ),
        }
        crate::alerts::configure(&cfg.alerts);
        if cfg.cache.persist {
            match resolver.cache().load(&Self::cache_file(&cfg)) {
                Ok(n) => tracing::info!("restored {n} cache entries"),
                Err(e) => tracing::debug!("no cache restored: {e:#}"),
            }
        }
        // Local-file lists load before serving; URL lists load in the background refresher.
        let mut local_lists = cfg.blocking.clone();
        local_lists.lists.retain(|_, l| l.path.is_some());
        blocking::refresh_all(resolver.blocker(), &local_lists, &cfg.server.state_dir).await;
        let (shutdown, rx) = watch::channel(false);
        let mut tasks = JoinSet::new();

        let mut dns_addrs = vec![];
        for addr in &cfg.server.listen {
            let (udp, tcp) = bind_pair(*addr).await?;
            let local = udp.local_addr()?;
            tracing::info!("dns listening on {local} (udp+tcp)");
            dns_addrs.push(local);
            tasks.spawn(serve_udp(Arc::new(udp), resolver.clone(), rx.clone()));
            tasks.spawn(serve_tcp(tcp, resolver.clone(), rx.clone()));
        }

        let tls_addrs = match &cfg.server.tls {
            Some(t) => {
                crate::tls_listen::start(
                    t,
                    resolver.clone(),
                    &cfg.server.state_dir,
                    &mut tasks,
                    rx.clone(),
                )
                .await?
                .0
            }
            None => Default::default(),
        };

        let http_addr = match cfg.server.http_listen {
            Some(a) => {
                let l = TcpListener::bind(a)
                    .await
                    .with_context(|| format!("binding http {a}"))?;
                let local = l.local_addr()?;
                tracing::info!("http listening on {local}");
                Some((l, local))
            }
            None => None,
        };

        let providers = crate::providers::ProviderStatuses::default();
        let server = Arc::new(Self {
            resolver: resolver.clone(),
            config_path: config_path.clone(),
            started: Instant::now(),
            dns_addrs,
            http_addr: http_addr.as_ref().map(|(_, a)| *a),
            tls_addrs,
            providers: providers.clone(),
            plugins: crate::plugins::PluginManager::new(
                resolver.rewrites().clone(),
                providers,
                cfg.server.state_dir.clone(),
                crate::plugins::base_dir(config_path.as_deref()),
                resolver.plugin_hot_set().clone(),
            ),
            sync: crate::config_sync::ConfigSync::new(config_path.clone()),
            shutdown,
            cache_reconfigured: tokio::sync::Notify::new(),
            tasks: tokio::sync::Mutex::new(JoinSet::new()),
        });

        if let Some((l, _)) = http_addr {
            tasks.spawn(serve_http(l, server.clone(), rx.clone()));
        }
        let ctl = control::bind(&cfg.server.control_socket)?;
        tasks.spawn(control::serve(ctl, server.clone(), rx.clone()));
        tasks.spawn(list_refresher(server.clone(), rx.clone()));
        tasks.spawn(crate::cluster::run(server.clone(), rx.clone()));
        tasks.spawn(crate::config_sync::run(server.clone(), rx.clone()));
        tasks.spawn(provider_watcher(server.clone(), rx.clone()));
        tasks.spawn(latency_sampler(rx.clone()));
        tasks.spawn(crate::upstream::dnssec::run(
            server.resolver.clone(),
            rx.clone(),
        ));
        // Always present: enabled/persist can be turned on by a later reload.
        tasks.spawn(cache_persister(server.clone(), rx.clone()));
        // Providers register after `static` (done in Resolver::new), giving static > pangolin > docker.
        // They stop on shutdown; config reload does not restart them.
        for h in crate::providers::start(
            &cfg.providers,
            &cfg.server.state_dir,
            server.resolver.rewrites(),
            &server.providers,
        ) {
            // Abort the provider when the server's task set is aborted on shutdown.
            struct AbortOnDrop(tokio::task::AbortHandle);
            impl Drop for AbortOnDrop {
                fn drop(&mut self) {
                    self.0.abort();
                }
            }
            let mut stop = rx.clone();
            tasks.spawn(async move {
                let _guard = AbortOnDrop(h.abort_handle());
                tokio::select! {
                    _ = h => {}
                    _ = stop.changed() => {}
                }
            });
        }
        server
            .plugins
            .set_services(Arc::new(PluginServices(server.resolver.downgrade())));
        server
            .plugins
            .set_list_sink(Arc::new(crate::plugins::blocklist::BlockerSink(
                server.resolver.blocker().clone(),
            )));
        server
            .plugins
            .set_group_sink(server.resolver.blocker().clone());
        // Plugins register after the built-in providers: static > pangolin > docker > plugins.
        // Cached plugin rules are published before the first (slower) WASM load.
        server.plugins.apply(&cfg.plugins).await;
        *server.tasks.lock().await = tasks;
        server.config_changed(&cfg, "start");
        server.snapshot(&cfg, "start");
        server.sync.note_reload(&cfg, "start");
        Ok(server)
    }

    /// Re-read config from disk and apply it.
    pub async fn reload(&self) -> Result<()> {
        self.reload_with_reason("reload").await
    }

    /// Reload and, on success, store a config snapshot tagged with `reason`.
    pub async fn reload_with_reason(&self, reason: &str) -> Result<()> {
        let path = self
            .config_path
            .as_ref()
            .context("server started without a config path")?;
        let cfg = Config::load(path)?;
        let old = self.resolver.config();
        let cache_schedule_changed = (
            old.cache.enabled,
            old.cache.persist,
            old.cache.persist_interval_secs,
        ) != (
            cfg.cache.enabled,
            cfg.cache.persist,
            cfg.cache.persist_interval_secs,
        );
        self.resolver.reload(&cfg)?;
        if cache_schedule_changed {
            self.cache_reconfigured.notify_one();
        }
        // A plugin whose new version fails to load keeps its previous instance.
        self.plugins.apply(&cfg.plugins).await;
        crate::alerts::configure(&cfg.alerts);
        tracing::info!("config reloaded");
        self.config_changed(&cfg, reason);
        self.snapshot(&cfg, reason);
        self.sync.note_reload(&cfg, reason);
        Ok(())
    }

    /// Snapshot store for the active config's state dir.
    pub fn snapshots(&self) -> crate::snapshot::SnapshotStore {
        crate::snapshot::SnapshotStore::new(&self.resolver.config().server.state_dir)
    }

    /// Emit `config-reloaded` (also on start). `subject` = config hash, `detail` = JSON
    /// `{source, origin (local|peer), hash, dir, files, config}`: the raw source files (comments kept) and the
    /// parsed config, so plugins (e.g. `config-history`) can version every change.
    fn config_changed(&self, cfg: &Config, source: &str) {
        let hash = crate::cluster::config_hash(cfg);
        let (dir, files) = self
            .config_path
            .as_ref()
            .and_then(|p| crate::snapshot::read_sources(p).ok())
            .unwrap_or_default();
        let detail = serde_json::json!({
            "source": source, "origin": if source.starts_with("peer") { "peer" } else { "local" },
            "hash": hash, "dir": dir, "files": files,
            "config": serde_json::to_value(cfg).unwrap_or_default(),
        });
        crate::plugins::bg::emit(
            crate::plugins::hot::ex::events::EventKind::ConfigReloaded,
            hash,
            detail.to_string(),
        );
    }

    /// Validate `files` as a config, write them to the config path (directory mode removes
    /// config files not in `files`), reload, and tag the change with `source`.
    pub async fn apply_config(
        &self,
        dir: bool,
        files: std::collections::BTreeMap<String, String>,
        source: &str,
    ) -> Result<String> {
        let path = self
            .config_path
            .as_ref()
            .context("server started without a config path")?;
        let snap = crate::snapshot::Snapshot {
            meta: crate::snapshot::SnapshotMeta {
                id: "apply".into(),
                created_at: 0,
                hash: String::new(),
                reason: source.into(),
            },
            dir,
            files,
        };
        snap.config().context("config does not validate")?;
        snap.restore(path)?;
        self.reload_with_reason(source).await?;
        Ok(crate::cluster::config_hash(&self.resolver.config()))
    }

    fn snapshot(&self, cfg: &Config, reason: &str) {
        let Some(path) = &self.config_path else {
            return;
        };
        match crate::snapshot::SnapshotStore::new(&cfg.server.state_dir).record(path, cfg, reason) {
            Ok(Some(m)) => tracing::info!(id = %m.id, "config snapshot stored"),
            Ok(None) => {}
            Err(e) => tracing::warn!("config snapshot failed: {e:#}"),
        }
    }

    /// Prometheus exposition for `/metrics`.
    pub fn render_metrics(&self) -> String {
        let providers: Vec<_> = self
            .providers
            .snapshot()
            .into_iter()
            .map(|(n, s)| crate::metrics::ProviderMetric {
                up: s.state == "ok",
                last_success_unix: s.last_success_unix,
                cached_at_unix: s.cached_at_unix,
                name: n,
            })
            .collect();
        let hash = crate::cluster::config_hash(&self.resolver.config());
        crate::metrics::global().render(
            Some(&self.resolver),
            &providers,
            &hash,
            self.started.elapsed().as_secs(),
        )
    }

    pub fn save_cache(&self) -> Result<usize> {
        let cfg = self.resolver.config();
        self.resolver.cache().save(&Self::cache_file(&cfg))
    }

    /// Stop listeners, persist cache, remove control socket.
    pub async fn shutdown(&self) {
        let _ = self.shutdown.send(true);
        self.plugins.shutdown().await;
        let mut tasks = std::mem::take(&mut *self.tasks.lock().await);
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        tasks.abort_all();
        let cfg = self.resolver.config();
        if cfg.cache.enabled && cfg.cache.persist {
            match self.save_cache() {
                Ok(n) => tracing::info!("persisted {n} cache entries"),
                Err(e) => tracing::error!("cache persist failed: {e:#}"),
            }
        }
        let _ = std::fs::remove_file(&cfg.server.control_socket);
    }
}

/// Bind UDP and TCP on the same port (handles port 0 by retrying).
async fn bind_pair(addr: SocketAddr) -> Result<(UdpSocket, TcpListener)> {
    for _ in 0..20 {
        let udp = UdpSocket::bind(addr)
            .await
            .with_context(|| format!("binding udp {addr}"))?;
        let local = udp.local_addr()?;
        match TcpListener::bind(local).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) if addr.port() == 0 => {
                tracing::debug!("tcp port {local} busy ({e}), retrying");
            }
            Err(e) => return Err(e).with_context(|| format!("binding tcp {addr}")),
        }
    }
    anyhow::bail!("could not bind udp+tcp pair on {addr}")
}

async fn serve_udp(sock: Arc<UdpSocket>, resolver: Resolver, mut stop: watch::Receiver<bool>) {
    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = sock.recv_from(&mut buf) => {
                let Ok((n, peer)) = r else { continue };
                crate::metrics::global().transport(crate::metrics::Transport::Udp);
                let data = buf[..n].to_vec();
                let sock = sock.clone();
                let resolver = resolver.clone();
                if resolver.ratelimit().enabled() {
                    tokio::spawn(async move {
                        if let Some(mut resp) = resolver.handle_bytes_limited(peer.ip(), &data, false).await {
                            let max = udp_limit(&data);
                            if resp.len() > max {
                                resp = truncate(&resp);
                            }
                            let _ = sock.send_to(&resp, peer).await;
                        }
                    });
                    continue;
                }
                tokio::spawn(async move {
                    if let Some(mut resp) = resolver.handle_bytes(peer.ip(), &data).await {
                        let max = udp_limit(&data);
                        if resp.len() > max {
                            resp = truncate(&resp);
                        }
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
        }
    }
}

fn udp_limit(req: &[u8]) -> usize {
    hickory_proto::op::Message::from_vec(req)
        .ok()
        .and_then(|m| m.edns.map(|e| e.max_payload() as usize))
        .unwrap_or(512)
        .clamp(512, 1232)
}

fn truncate(resp: &[u8]) -> Vec<u8> {
    match hickory_proto::op::Message::from_vec(resp) {
        Ok(m) => m.truncate().to_vec().unwrap_or_default(),
        Err(_) => vec![],
    }
}

async fn serve_tcp(l: TcpListener, resolver: Resolver, mut stop: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((mut s, peer)) = r else { continue };
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    loop {
                        let Ok(Ok(len)) = tokio::time::timeout(Duration::from_secs(10), s.read_u16()).await else { return };
                        let mut buf = vec![0u8; len as usize];
                        if s.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        crate::metrics::global().transport(crate::metrics::Transport::Tcp);
                        let resp = if resolver.ratelimit().enabled() { resolver.handle_bytes_limited(peer.ip(), &buf, true).await } else { resolver.handle_bytes(peer.ip(), &buf).await };
                        let Some(resp) = resp else { return };
                        let mut out = (resp.len() as u16).to_be_bytes().to_vec();
                        out.extend_from_slice(&resp);
                        if s.write_all(&out).await.is_err() {
                            return;
                        }
                    }
                });
            }
        }
    }
}

async fn serve_http(l: TcpListener, server: Arc<Server>, stop: watch::Receiver<bool>) {
    let api = crate::api::AppState::new(server.clone());
    let handler: HttpHandler = Arc::new(move |path: &str, query: Option<&str>| {
        if let Some(rest) = path.strip_prefix("/plugins/") {
            let (server, rest, query) = (server.clone(), rest.to_string(), query.map(String::from));
            return Box::pin(async move { plugin_route(&server, &rest, query.as_deref()).await });
        }
        let r = match path {
            "/health" => {
                let cfg = server.resolver.config();
                let degraded = upstreams_down(&cfg);
                let mut v = serde_json::json!({
                    "status": if degraded.is_some() { "degraded" } else { "ok" },
                    "uptime_secs": server.started.elapsed().as_secs(),
                    "providers": server.providers.snapshot(),
                    "config_hash": crate::cluster::config_hash(&cfg),
                    "sync_hash": server.sync.hash(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "build": crate::build::local(),
                });
                let code = match degraded {
                    Some(reason) => {
                        v["reason"] = reason.into();
                        http::StatusCode::SERVICE_UNAVAILABLE
                    }
                    None => http::StatusCode::OK,
                };
                (code, "application/json", v.to_string())
            }
            "/metrics" => (
                http::StatusCode::OK,
                "text/plain; version=0.0.4",
                server.render_metrics(),
            ),
            _ => (
                http::StatusCode::NOT_FOUND,
                "application/json",
                "{\"error\":\"not found\"}".to_string(),
            ),
        };
        Box::pin(std::future::ready(r))
    });
    serve_http_with(l, handler, Some(api), stop).await
}

/// `/health` degraded reason: every configured upstream is down per `[health]`.
fn upstreams_down(cfg: &crate::config::Config) -> Option<String> {
    let labels: Vec<String> = cfg
        .upstream
        .servers
        .iter()
        .chain(&cfg.upstream.fallback_servers)
        .filter_map(|s| crate::upstream::Upstream::parse(s).ok())
        .map(|u| u.label())
        .collect();
    crate::upstream::score::board().all_down(
        &labels,
        cfg.health.upstream_failures,
        cfg.health.upstream_down_secs,
        std::time::Instant::now(),
    )
}

/// `GET /plugins/<name>/<method>?k=v&...` -> plugin `control.call(method, {"k": "v", ...})`.
/// Query values arrive as JSON strings. For dashboards (e.g. Grafana JSON / Infinity datasource).
async fn plugin_route(server: &Server, rest: &str, query: Option<&str>) -> HttpResponse {
    let json = "application/json";
    let err = |status, m: String| (status, json, serde_json::json!({ "error": m }).to_string());
    let Some((name, method)) = rest
        .split_once('/')
        .filter(|(n, m)| !n.is_empty() && !m.is_empty() && !m.contains('/'))
    else {
        return err(
            http::StatusCode::NOT_FOUND,
            "use /plugins/<name>/<method>".into(),
        );
    };
    let mut params = serde_json::Map::new();
    for kv in query.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        params.insert(pct_decode(k), serde_json::Value::String(pct_decode(v)));
    }
    let params = if params.is_empty() {
        "null".to_string()
    } else {
        serde_json::Value::Object(params).to_string()
    };
    match server.plugins.call(name, method, &params).await {
        Ok(body) => (http::StatusCode::OK, json, body),
        Err(e) if e.to_string().contains("not running") => {
            err(http::StatusCode::NOT_FOUND, format!("{e:#}"))
        }
        Err(e) => err(http::StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                Some(v) => {
                    out.push(v);
                    i += 2;
                }
                None => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `(status, content-type, body)`.
type HttpResponse = (http::StatusCode, &'static str, String);

/// Maps a request path and query to a response.
type HttpHandler = Arc<
    dyn Fn(
            &str,
            Option<&str>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = HttpResponse> + Send>>
        + Send
        + Sync,
>;

/// HTTP/1.1 server (hyper) for the health/metrics endpoints.
async fn serve_http_with(
    l: TcpListener,
    handler: HttpHandler,
    api: Option<Arc<crate::api::AppState>>,
    mut stop: watch::Receiver<bool>,
) {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper_util::rt::{TokioIo, TokioTimer};
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((s, peer)) = r else { continue };
                let handler = handler.clone();
                let api = api.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let path = req.uri().path();
                        // Web UI: any non-reserved path when the API state is present and `api.ui` is on.
                        let ui = api.as_ref().is_some_and(|a| !crate::ui::reserved(path) && a.ui_enabled());
                        let api = api.clone().filter(|_| path.starts_with(crate::api::PREFIX));
                        let fixed = (api.is_none() && !ui).then(|| handler(path, req.uri().query()));
                        async move {
                            if ui {
                                return Ok::<_, std::convert::Infallible>(crate::ui::serve(req.method(), req.uri().path()));
                            }
                            if let Some(api) = api {
                                return Ok::<_, std::convert::Infallible>(crate::api::http::serve(&api, req, Some(peer.ip())).await);
                            }
                            let (status, ctype, body) = fixed.expect("set when not api").await;
                            Ok(hyper::Response::builder()
                                .status(status)
                                .header(http::header::CONTENT_TYPE, ctype)
                                .body(Full::new(Bytes::from(body)))
                                .expect("valid response"))
                        }
                    });
                    let conn = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(5))
                        // Match the previous wire format: `Content-Type` casing, one request per connection.
                        .title_case_headers(true)
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(s), svc);
                    let _ = tokio::time::timeout(Duration::from_secs(60), conn).await;
                });
            }
        }
    }
}

async fn list_refresher(server: Arc<Server>, mut stop: watch::Receiver<bool>) {
    loop {
        let cfg = server.resolver.config();
        blocking::refresh_all(
            server.resolver.blocker(),
            &cfg.blocking,
            &cfg.server.state_dir,
        )
        .await;
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(Duration::from_secs(cfg.blocking.refresh_secs.max(60))) => {}
        }
    }
}

/// Feed the dashboard latency sparkline (`/api/v1/stats` `query_latency.series`).
async fn latency_sampler(mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(crate::metrics::LATENCY_SAMPLE_SECS));
    tick.tick().await;
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => crate::metrics::global().sample_latency(now_unix()),
        }
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn cache_persister(server: Arc<Server>, mut stop: watch::Receiver<bool>) {
    loop {
        let secs = server.resolver.config().cache.persist_interval_secs.max(10);
        tokio::select! {
            _ = stop.changed() => return,
            _ = server.cache_reconfigured.notified() => continue,
            _ = tokio::time::sleep(Duration::from_secs(secs)) => {
                let cfg = server.resolver.config();
                if cfg.cache.enabled && cfg.cache.persist
                    && let Err(e) = server.save_cache()
                {
                    tracing::warn!("periodic cache persist failed: {e:#}");
                }
            }
        }
    }
}

/// Alert when a rewrite provider transitions out of `ok`.
async fn provider_watcher(server: Arc<Server>, mut stop: watch::Receiver<bool>) {
    let mut bad: std::collections::HashSet<String> = Default::default();
    loop {
        for (name, st) in server.providers.snapshot() {
            let key = format!("provider:{name}");
            if st.state == "stale" || st.state == "error" {
                if bad.insert(name.clone()) {
                    crate::alerts::fire(
                        &key,
                        format!("Provider {name} failing"),
                        format!("state {}: {}", st.state, st.last_error.unwrap_or_default()),
                        crate::alerts::Priority::High,
                    );
                }
            } else if st.state == "ok" && bad.remove(&name) {
                crate::alerts::resolved(&key);
            }
        }
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(Duration::from_secs(15)) => {}
        }
    }
}

/// `dns.resolve` / `node()` for plugins. Holds a weak resolver handle so plugins never
/// keep a shut-down server alive.
struct PluginServices(crate::pipeline::WeakResolver);

impl crate::plugins::hot::HostServices for PluginServices {
    fn resolve(
        &self,
        name: String,
        qtype: u16,
    ) -> futures::future::BoxFuture<'static, Result<Vec<crate::plugins::hot::DnsRecord>, String>>
    {
        let r = self.0.upgrade();
        Box::pin(async move {
            let r = r.ok_or("server stopped")?;
            let rt = hickory_proto::rr::RecordType::from(qtype);
            let m = r
                .resolve_for_plugin(&name, rt)
                .await
                .map_err(|e| format!("{e:#}"))?;
            match m.metadata.response_code {
                hickory_proto::op::ResponseCode::NoError => {
                    Ok(crate::pipeline::to_plugin_records(&m.answers))
                }
                rc => Err(rc.to_string()),
            }
        })
    }

    fn node(&self) -> crate::plugins::hot::NodeInfo {
        crate::plugins::hot::NodeInfo {
            name: crate::plugins::hot::node_name(),
            vrrp_state: crate::metrics::global().current_vrrp_state(),
            config_hash: self
                .0
                .upgrade()
                .map(|r| crate::cluster::config_hash(&r.config()))
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn start() -> (SocketAddr, watch::Sender<bool>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let handler: HttpHandler = Arc::new(|p: &str, _q: Option<&str>| {
            Box::pin(std::future::ready(match p {
                "/health" => (
                    http::StatusCode::OK,
                    "application/json",
                    "{\"status\":\"ok\"}".into(),
                ),
                _ => (
                    http::StatusCode::NOT_FOUND,
                    "application/json",
                    "{\"error\":\"not found\"}".into(),
                ),
            }))
        });
        tokio::spawn(serve_http_with(l, handler, None, rx));
        (addr, tx)
    }

    async fn roundtrip(addr: SocketAddr, parts: &[&str]) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        for p in parts {
            s.write_all(p.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn request_in_partial_writes() {
        let (addr, _tx) = start().await;
        let out = roundtrip(
            addr,
            &[
                "GE",
                "T /hea",
                "lth?x=1 HTTP/1.1\r\nHo",
                "st: a\r\nConnection: close\r\n",
                "\r\n",
            ],
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
        assert!(
            out.to_ascii_lowercase()
                .contains("content-type: application/json"),
            "{out}"
        );
        assert!(out.ends_with("{\"status\":\"ok\"}"), "{out}");
    }

    #[test]
    fn health_degraded_when_all_upstreams_down() {
        let mut cfg = crate::config::Config::default();
        cfg.upstream.servers = vec!["udp://192.0.2.71:53".into(), "udp://192.0.2.72:53".into()];
        cfg.health = crate::config::HealthConfig {
            upstream_failures: 2,
            upstream_down_secs: 0,
        };
        let ucfg = crate::config::UpstreamConfig {
            eject_after: 0,
            ..Default::default()
        };
        let labels: Vec<String> = cfg
            .upstream
            .servers
            .iter()
            .map(|s| crate::upstream::Upstream::parse(s).unwrap().label())
            .collect();
        let b = crate::upstream::score::board();
        assert_eq!(upstreams_down(&cfg), None);
        for l in &labels {
            b.record_err(l, true, &ucfg);
            b.record_err(l, true, &ucfg);
        }
        assert!(upstreams_down(&cfg).is_some_and(|r| r.contains("all 2 upstreams")));
        b.record_ok(&labels[0], Duration::from_millis(3));
        assert_eq!(upstreams_down(&cfg), None);
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(pct_decode("192.168.1.5"), "192.168.1.5");
        assert_eq!(pct_decode("a%2Fb+c%"), "a/b c%");
        assert_eq!(pct_decode("%zz%41"), "%zzA");
    }

    #[tokio::test]
    async fn not_found() {
        let (addr, _tx) = start().await;
        let out = roundtrip(
            addr,
            &["GET /nope HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"],
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 404 Not Found\r\n"), "{out}");
        assert!(out.ends_with("{\"error\":\"not found\"}"), "{out}");
    }
}
