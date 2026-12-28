//! Network listeners (UDP/TCP DNS, HTTP health), background jobs and lifecycle.

mod resolution_metrics;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, broadcast, watch};
use tokio::task::JoinSet;

use warren_blocking as blocking;
use warren_config::Config;
pub use warren_observability::events::SseEvent;
use warren_observability::events::Transport;
use warren_pipeline::{Resolver, SyncWireOutcome, WireResponse};

const MAX_UDP_INFLIGHT: usize = 4096;
const MAX_TCP_CONNS: usize = 1024;
const MAX_TCP_CONNS_PER_IP: usize = 32;
const TCP_MAX_INFLIGHT: usize = 64;
const SSE_CHANNEL_CAPACITY: usize = 512;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_IDLE_TIMEOUT_BUSY: Duration = Duration::from_secs(5);
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Optional HTTP server hook invoked when `server.http_listen` is bound.
pub type HttpServerHook = Arc<
    dyn Fn(
            TcpListener,
            Arc<Server>,
            watch::Receiver<bool>,
        ) -> futures::future::BoxFuture<'static, ()>
        + Send
        + Sync,
>;

/// Optional control socket server hook invoked when binding `server.control_socket`.
pub type ControlServerHook = Arc<
    dyn Fn(
            &std::path::Path,
            Arc<Server>,
            watch::Receiver<bool>,
        ) -> Result<futures::future::BoxFuture<'static, ()>>
        + Send
        + Sync,
>;

/// Pluggable hooks for [`Server::start_with`] (allowing `server` to stay decoupled from `api` / `ui`).
#[derive(Clone, Default)]
pub struct ServerHooks {
    pub http_server: Option<HttpServerHook>,
    pub control_server: Option<ControlServerHook>,
}

/// Lightweight snapshot of `acl.allow` / `acl.deny` for zero-alloc pre-spawn UDP drops.
struct AclSnapshot {
    allow: Vec<IpNet>,
    deny: Vec<IpNet>,
}

impl AclSnapshot {
    fn from_config(cfg: &Config) -> Self {
        let mut allow = cfg.acl.allow.clone();
        let mut push_unique = |net: IpNet| {
            if !allow.contains(&net) {
                allow.push(net);
            }
        };
        for z in &cfg.zones {
            if !z.enabled {
                continue;
            }
            for p in &z.primaries {
                if let Ok(sa) = warren_config::parse_addr_or_ip(p) {
                    push_unique(IpNet::from(sa.ip()));
                }
            }
            for entry in z.allow_update.iter().chain(&z.allow_transfer) {
                if let Some(raw) = &entry.cidr {
                    let trimmed = raw.trim();
                    if let Ok(net) = trimmed.parse::<IpNet>() {
                        push_unique(net);
                    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                        push_unique(IpNet::from(ip));
                    }
                }
            }
        }
        Self {
            allow,
            deny: cfg.acl.deny.clone(),
        }
    }

    fn allows(&self, client: IpAddr) -> bool {
        let client = match client {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(client),
            c => c,
        };
        self.allow.iter().any(|n| n.contains(&client))
            && (self.deny.is_empty() || !self.deny.iter().any(|n| n.contains(&client)))
    }
}

pub struct Server {
    pub resolver: Resolver,
    pub config_path: Option<PathBuf>,
    pub started: Instant,
    pub dns_addrs: Vec<SocketAddr>,
    pub http_addr: Option<SocketAddr>,
    /// Bound DoT / DoH / DoQ listeners (empty without `server.tls`).
    pub tls_addrs: warren_tls::Bound,
    /// Dynamic rewrite provider health (Pangolin, Docker).
    pub providers: crate::providers::ProviderStatuses,
    /// WASM plugins (rule providers), hot reloaded with the config.
    pub plugins: warren_plugins::PluginManager,
    /// Peer config sync (`cluster.sync`).
    pub sync: crate::config_sync::ConfigSync,
    pub readiness: crate::readiness::Readiness,
    /// Built-in local query log ring buffer (`querylog`).
    pub querylog: Arc<warren_dns_data::querylog::LocalQueryLog>,
    /// Broadcast channel for authenticated SSE live events (`GET /api/v1/events`).
    pub events_tx: broadcast::Sender<SseEvent>,
    acl: Arc<ArcSwap<AclSnapshot>>,
    reload_gen: AtomicU64,
    shutdown: watch::Sender<bool>,
    /// Wake the persistence loop on reload so interval changes do not wait out the old timer.
    cache_reconfigured: tokio::sync::Notify,
    /// Wake the blocklist refresher on reload when blocking lists or refresh settings change.
    list_refresh_notify: Arc<tokio::sync::Notify>,
    /// Wake the authoritative zone daemon on config reload.
    zones_reconfigured: Arc<tokio::sync::Notify>,
    /// Wake the periodic recursor re-primer on reload when mode or recursor settings change.
    recursor_reconfigured: tokio::sync::Notify,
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

    /// Monotonic counter incremented on every successful config reload.
    pub fn reload_generation(&self) -> u64 {
        self.reload_gen.load(Ordering::Acquire)
    }

    /// Broadcast an SSE event (no-op when no SSE client is connected).
    pub fn emit_sse(&self, event: &'static str, data: impl FnOnce() -> String) {
        if self.events_tx.receiver_count() > 0 {
            let _ = self.events_tx.send(SseEvent {
                event,
                data: data(),
            });
        }
    }

    /// Bind all listeners and start background jobs with caller-supplied [`ServerHooks`].
    pub async fn start_with(
        cfg: Config,
        config_path: Option<PathBuf>,
        hooks: ServerHooks,
    ) -> Result<Arc<Self>> {
        cfg.apply_overrides()?;
        let resolver = Resolver::new(&cfg)?;
        let (zone_tx, zone_rx) =
            tokio::sync::mpsc::unbounded_channel::<warren_pipeline::ZoneEvent>();
        resolver.attach_zone_events(zone_tx);
        let acl = Arc::new(ArcSwap::from_pointee(AclSnapshot::from_config(&cfg)));
        if let Some(st) =
            warren_observability::metrics::global().vrrp_state_restore(&Self::vrrp_file(&cfg))
        {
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
        warren_observability::alerts::configure(&cfg.alerts);
        let querylog = Arc::new(warren_dns_data::querylog::LocalQueryLog::new(
            &cfg.querylog,
            &cfg.server.state_dir,
        ));
        if querylog.persist_enabled() {
            match querylog.load() {
                Ok(n) => tracing::info!("restored {n} local querylog entries"),
                Err(e) => tracing::warn!("local querylog not restored: {e:#}"),
            }
        }
        let (events_tx, _) = broadcast::channel(SSE_CHANNEL_CAPACITY);
        resolver.plugin_hot_set().logs.set_privacy(
            warren_dns_data::querylog::PrivacyFilter::from_config(&cfg.querylog),
        );
        resolver
            .plugin_hot_set()
            .logs
            .set_local(Some(querylog.clone()));
        resolver.plugin_hot_set().logs.set_sse(events_tx.clone());
        if cfg.cache.persist {
            match resolver
                .cache()
                .load_with_policy(&Self::cache_file(&cfg), resolver.cache_policy_hash())
            {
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
            tasks.spawn(serve_udp(
                Arc::new(udp),
                resolver.clone(),
                acl.clone(),
                rx.clone(),
            ));
            tasks.spawn(serve_tcp(tcp, resolver.clone(), rx.clone()));
        }

        let tls_addrs = match &cfg.server.tls {
            Some(t) => {
                warren_tls::start(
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
            plugins: warren_plugins::PluginManager::new(
                resolver.rewrites().clone(),
                providers,
                cfg.server.state_dir.clone(),
                warren_plugins::base_dir(config_path.as_deref()),
                resolver.plugin_hot_set().clone(),
            ),
            sync: crate::config_sync::ConfigSync::new(config_path.clone()),
            readiness: Default::default(),
            querylog,
            events_tx,
            acl,
            reload_gen: AtomicU64::new(0),
            shutdown,
            cache_reconfigured: tokio::sync::Notify::new(),
            list_refresh_notify: Arc::new(tokio::sync::Notify::new()),
            zones_reconfigured: Arc::new(tokio::sync::Notify::new()),
            recursor_reconfigured: tokio::sync::Notify::new(),
            tasks: tokio::sync::Mutex::new(JoinSet::new()),
        });

        if let Some((l, _)) = http_addr
            && let Some(http_server) = hooks.http_server
        {
            tasks.spawn(http_server(l, server.clone(), rx.clone()));
        }
        if let Some(control_server) = hooks.control_server {
            let fut = control_server(&cfg.server.control_socket, server.clone(), rx.clone())?;
            tasks.spawn(fut);
        }
        tasks.spawn(list_refresher(server.clone(), rx.clone()));
        tasks.spawn(zone_daemon(server.clone(), zone_rx, rx.clone()));
        tasks.spawn(crate::cluster::run(server.clone(), rx.clone()));
        tasks.spawn(crate::config_sync::run(server.clone(), rx.clone()));
        tasks.spawn(provider_watcher(server.clone(), rx.clone()));
        tasks.spawn(latency_sampler(rx.clone()));
        let dnssec_resolver = server.resolver.clone();
        tasks.spawn(warren_upstream::dnssec::run(
            move || Arc::new(dnssec_resolver.config()),
            rx.clone(),
        ));
        // Always present: enabled/persist can be turned on by a later reload.
        tasks.spawn(cache_persister(server.clone(), rx.clone()));
        tasks.spawn(recursor_reprimer(server.clone(), rx.clone()));
        tasks.spawn(dnscrypt_cert_refresher(rx.clone()));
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
            .set_list_sink(Arc::new(warren_plugins::blocklist::BlockerSink(
                server.resolver.blocker().clone(),
            )));
        server
            .plugins
            .set_group_sink(server.resolver.blocker().clone());
        // Plugins register after the built-in providers: static > pangolin > docker > plugins.
        // Cached plugin rules are published before the first (slower) WASM load.
        server.plugins.apply(&cfg.plugins).await;
        if cfg.upstream.mode == warren_config::UpstreamMode::Recursive
            && cfg.upstream.recursor.prime
            && let Some(rec) = server.resolver.recursor()
        {
            rec.spawn_prime();
        }
        server.config_changed(&cfg, "start");
        server.snapshot(&cfg, "start");
        server.sync.note_reload(&cfg, "start");
        // Restore missing-peer state before readiness reconciles open incidents.
        tasks.spawn(crate::readiness::run(server.clone(), rx));
        *server.tasks.lock().await = tasks;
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
        let old_recursor = self.resolver.recursor();
        let cache_schedule_changed = (
            old.cache.enabled,
            old.cache.persist,
            old.cache.persist_interval_secs,
        ) != (
            cfg.cache.enabled,
            cfg.cache.persist,
            cfg.cache.persist_interval_secs,
        );
        let lists_changed = cfg.blocking.lists != old.blocking.lists
            || cfg.blocking.refresh_secs != old.blocking.refresh_secs
            || (cfg.blocking.enabled && !old.blocking.enabled);
        let recursor_changed = old.upstream.mode != cfg.upstream.mode
            || old.upstream.recursor != cfg.upstream.recursor;
        self.resolver.reload(&cfg)?;
        self.zones_reconfigured.notify_one();
        if lists_changed {
            self.list_refresh_notify.notify_one();
        }
        if recursor_changed {
            self.recursor_reconfigured.notify_one();
        }
        if cfg.upstream.mode == warren_config::UpstreamMode::Recursive
            && cfg.upstream.recursor.prime
            && let Some(rec) = self.resolver.recursor()
            && !old_recursor
                .as_ref()
                .is_some_and(|prev| Arc::ptr_eq(prev, &rec))
        {
            rec.spawn_prime();
        }
        self.acl.store(Arc::new(AclSnapshot::from_config(&cfg)));
        self.reload_gen.fetch_add(1, Ordering::Release);
        if cache_schedule_changed {
            self.cache_reconfigured.notify_one();
        }
        // A plugin whose new version fails to load keeps its previous instance.
        self.plugins.apply(&cfg.plugins).await;
        self.querylog.reconfigure(&cfg.querylog);
        self.resolver.plugin_hot_set().logs.set_privacy(
            warren_dns_data::querylog::PrivacyFilter::from_config(&cfg.querylog),
        );
        self.resolver.plugin_hot_set().logs.refresh_active();
        warren_observability::alerts::configure(&cfg.alerts);
        tracing::info!("config reloaded");
        self.config_changed(&cfg, reason);
        self.snapshot(&cfg, reason);
        self.sync.note_reload(&cfg, reason);
        self.emit_sse("status", || r#"{"kind":"reload"}"#.into());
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
        warren_observability::events::emit(
            warren_observability::events::EventKind::ConfigReloaded,
            hash,
            detail.to_string(),
        );
    }

    /// Validate `files` as a config, write them to the config path (directory mode removes
    /// config files not in `files`), reload, and tag the change with `source`.
    ///
    /// Serialized via `sync.write_lock`; if writing or reloading fails, the prior on-disk
    /// config files (bytes, existence, and permissions) are restored atomically.
    pub async fn apply_config(
        &self,
        dir: bool,
        files: std::collections::BTreeMap<String, String>,
        source: &str,
    ) -> Result<String> {
        let _guard = self.sync.write_lock.lock().await;
        let snap = crate::snapshot::Snapshot {
            meta: crate::snapshot::SnapshotMeta {
                id: "apply".into(),
                created_at: 0,
                hash: String::new(),
                reason: source.into(),
            },
            dir,
            files,
            sibling: Default::default(),
        };
        self.apply_snapshot_locked(&snap, source).await
    }

    /// Caller holds sync.write_lock across target selection and reload.
    pub async fn apply_snapshot_locked(
        &self,
        snap: &crate::snapshot::Snapshot,
        source: &str,
    ) -> Result<String> {
        let path = self
            .config_path
            .as_ref()
            .context("server started without a config path")?;
        let backup = snap.restore(path)?;
        if let Err(err) = self.reload_with_reason(source).await {
            return Err(backup.revert(err.context("reload failed")));
        }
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
            .map(|(n, s)| warren_observability::metrics::ProviderMetric {
                up: s.state == "ok",
                last_success_unix: s.last_success_unix,
                cached_at_unix: s.cached_at_unix,
                name: n,
            })
            .collect();
        let hash = crate::cluster::config_hash(&self.resolver.config());
        render_metrics_with(
            warren_observability::metrics::global(),
            Some(&self.resolver),
            &providers,
            &hash,
            self.started.elapsed().as_secs(),
        )
    }

    pub fn save_cache(&self) -> Result<usize> {
        let cfg = self.resolver.config();
        let (cache, policy_hash) = self.resolver.cache_and_policy();
        cache.save_with_policy(&Self::cache_file(&cfg), policy_hash)
    }

    pub async fn save_cache_async(&self) -> Result<usize> {
        let path = Self::cache_file(&self.resolver.config());
        let (cache, policy_hash) = self.resolver.cache_and_policy();
        tokio::task::spawn_blocking(move || cache.save_with_policy(&path, policy_hash))
            .await
            .context("cache persist task panicked")?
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
            match self.save_cache_async().await {
                Ok(n) => tracing::info!("persisted {n} cache entries"),
                Err(e) => tracing::error!("cache persist failed: {e:#}"),
            }
        }
        self.resolver.plugin_hot_set().logs.set_local(None);
        if self.querylog.persist_enabled() {
            match self.querylog.save() {
                Ok(()) => tracing::info!(entries = self.querylog.len(), "persisted local querylog"),
                Err(e) => tracing::error!("local querylog persist failed: {e:#}"),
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

#[cfg(target_os = "linux")]
mod pktinfo {
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;

    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    #[derive(Clone, Copy)]
    pub(super) enum PktInfo {
        V4(libc::in_pktinfo),
        V6(libc::in6_pktinfo),
    }

    /// Enable `IP_PKTINFO` (IPv4) or `IPV6_RECVPKTINFO` (IPv6) on a wildcard UDP socket.
    pub(super) fn enable(sock: &UdpSocket) -> io::Result<()> {
        let local = sock.local_addr()?;
        let fd = sock.as_raw_fd();
        let on: libc::c_int = 1;
        let ret = if local.is_ipv4() {
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    (&on as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            }
        } else {
            // Dual-stack IPv6 sockets may also receive IPv4-mapped packets; enable IP_PKTINFO
            // best-effort alongside IPV6_RECVPKTINFO.
            let _ = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    (&on as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_RECVPKTINFO,
                    (&on as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            }
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn sockaddr_to_std(
        src: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> io::Result<SocketAddr> {
        let family = libc::c_int::from(src.ss_family);
        if family == libc::AF_INET && (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() {
            let sa = unsafe { *(src as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
            let port = u16::from_be(sa.sin_port);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        } else if family == libc::AF_INET6
            && (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>()
        {
            let sa =
                unsafe { *(src as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            let port = u16::from_be(sa.sin6_port);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sa.sin6_flowinfo,
                sa.sin6_scope_id,
            )))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported peer address family {family}"),
            ))
        }
    }

    fn std_to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        match addr {
            SocketAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from(*v4.ip()).to_be(),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    std::ptr::write(
                        (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                        sa,
                    );
                }
                (
                    storage,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            SocketAddr::V6(v6) => {
                let sa = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                unsafe {
                    std::ptr::write(
                        (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                        sa,
                    );
                }
                (
                    storage,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    }

    pub(super) async fn recv_with_pktinfo(
        sock: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<PktInfo>)> {
        sock.async_io(Interest::READABLE, || {
            let mut src: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut cmsg_buf = [0u64; 16];
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = (&mut src as *mut libc::sockaddr_storage).cast();
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;

            let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let peer = sockaddr_to_std(&src, msg.msg_namelen)?;

            let mut pktinfo = None;
            let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
            while !cmsg.is_null() {
                let hdr = unsafe { &*cmsg };
                if hdr.cmsg_level == libc::IPPROTO_IP && hdr.cmsg_type == libc::IP_PKTINFO {
                    let need =
                        unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as _) }
                            as usize;
                    if (hdr.cmsg_len as usize) >= need {
                        let mut info: libc::in_pktinfo = unsafe { std::mem::zeroed() };
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                libc::CMSG_DATA(cmsg),
                                (&mut info as *mut libc::in_pktinfo).cast(),
                                std::mem::size_of::<libc::in_pktinfo>(),
                            );
                        }
                        pktinfo = Some(PktInfo::V4(info));
                    }
                } else if hdr.cmsg_level == libc::IPPROTO_IPV6
                    && hdr.cmsg_type == libc::IPV6_PKTINFO
                {
                    let need =
                        unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as _) }
                            as usize;
                    if (hdr.cmsg_len as usize) >= need {
                        let mut info: libc::in6_pktinfo = unsafe { std::mem::zeroed() };
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                libc::CMSG_DATA(cmsg),
                                (&mut info as *mut libc::in6_pktinfo).cast(),
                                std::mem::size_of::<libc::in6_pktinfo>(),
                            );
                        }
                        pktinfo = Some(PktInfo::V6(info));
                    }
                }
                cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
            }
            Ok((n as usize, peer, pktinfo))
        })
        .await
    }

    fn sendmsg_pktinfo(
        sock: &UdpSocket,
        buf: &[u8],
        peer: SocketAddr,
        info: PktInfo,
    ) -> io::Result<usize> {
        let (mut dst, dst_len) = std_to_sockaddr(peer);
        let mut iov = libc::iovec {
            iov_base: buf.as_ptr().cast_mut().cast(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u64; 16];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut dst as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = dst_len;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();

        match info {
            PktInfo::V4(mut v4) => {
                // Keep ipi_spec_dst (source IP) and ipi_ifindex; clear ipi_addr so the
                // destination stays `peer`.
                v4.ipi_addr = libc::in_addr { s_addr: 0 };
                let data_len = std::mem::size_of::<libc::in_pktinfo>() as _;
                msg.msg_controllen = unsafe { libc::CMSG_SPACE(data_len) } as _;
                let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
                if !cmsg.is_null() {
                    unsafe {
                        (*cmsg).cmsg_level = libc::IPPROTO_IP;
                        (*cmsg).cmsg_type = libc::IP_PKTINFO;
                        (*cmsg).cmsg_len = libc::CMSG_LEN(data_len) as _;
                        std::ptr::copy_nonoverlapping(
                            (&v4 as *const libc::in_pktinfo).cast::<u8>(),
                            libc::CMSG_DATA(cmsg),
                            std::mem::size_of::<libc::in_pktinfo>(),
                        );
                    }
                }
            }
            PktInfo::V6(v6) => {
                let data_len = std::mem::size_of::<libc::in6_pktinfo>() as _;
                msg.msg_controllen = unsafe { libc::CMSG_SPACE(data_len) } as _;
                let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
                if !cmsg.is_null() {
                    unsafe {
                        (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                        (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                        (*cmsg).cmsg_len = libc::CMSG_LEN(data_len) as _;
                        std::ptr::copy_nonoverlapping(
                            (&v6 as *const libc::in6_pktinfo).cast::<u8>(),
                            libc::CMSG_DATA(cmsg),
                            std::mem::size_of::<libc::in6_pktinfo>(),
                        );
                    }
                }
            }
        }

        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_DONTWAIT) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    pub(super) fn try_send_with_pktinfo(
        sock: &UdpSocket,
        buf: &[u8],
        peer: SocketAddr,
        pktinfo: Option<PktInfo>,
    ) -> io::Result<usize> {
        let Some(info) = pktinfo else {
            return sock.try_send_to(buf, peer);
        };
        sock.try_io(Interest::WRITABLE, || {
            sendmsg_pktinfo(sock, buf, peer, info)
        })
    }

    pub(super) async fn send_with_pktinfo(
        sock: &UdpSocket,
        buf: &[u8],
        peer: SocketAddr,
        pktinfo: Option<PktInfo>,
    ) -> io::Result<usize> {
        let Some(info) = pktinfo else {
            return sock.send_to(buf, peer).await;
        };
        sock.async_io(Interest::WRITABLE, || {
            sendmsg_pktinfo(sock, buf, peer, info)
        })
        .await
    }
}

async fn serve_udp(
    sock: Arc<UdpSocket>,
    resolver: Resolver,
    acl: Arc<ArcSwap<AclSnapshot>>,
    stop: watch::Receiver<bool>,
) {
    #[cfg(target_os = "linux")]
    if sock.local_addr().is_ok_and(|a| a.ip().is_unspecified()) {
        match pktinfo::enable(&sock) {
            Ok(()) => {
                serve_udp_pktinfo(sock, resolver, acl, stop).await;
                return;
            }
            Err(e) => {
                tracing::warn!(
                    "could not enable IP_PKTINFO/IPV6_RECVPKTINFO on wildcard UDP socket: {e}; falling back to plain send_to"
                );
            }
        }
    }
    serve_udp_plain(sock, resolver, acl, stop).await;
}

#[inline]
fn finalize_udp_response(res: WireResponse) -> Vec<u8> {
    let max = usize::from(res.client_udp_max).clamp(512, 1232);
    if res.bytes.len() > max {
        truncate(&res.bytes)
    } else {
        res.bytes
    }
}

async fn serve_udp_plain(
    sock: Arc<UdpSocket>,
    resolver: Resolver,
    acl: Arc<ArcSwap<AclSnapshot>>,
    mut stop: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_UDP_INFLIGHT));
    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = sock.recv_from(&mut buf) => {
                let Ok((n, peer)) = r else { continue };
                warren_observability::metrics::global().transport(Transport::Udp);
                // Drop ACL-rejected and rate-limited packets before allocating or spawning.
                if !acl.load().allows(peer.ip()) {
                    continue;
                }
                if resolver.ratelimit().enabled()
                    && let Some(action) = resolver.ratelimit().check(peer.ip())
                {
                    if let Some(resp) = warren_dns_data::ratelimit::respond(action, &buf[..n], false) {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                    continue;
                }
                // Synchronous inline fast path: zero packet copy, zero semaphore permit, zero spawn.
                match resolver.try_handle_bytes_sync(&buf[..n], peer.ip(), Transport::Udp) {
                    SyncWireOutcome::Done(None) => continue,
                    SyncWireOutcome::Done(Some(res)) => {
                        let resp = finalize_udp_response(res);
                        if !resp.is_empty() {
                            match sock.try_send_to(&resp, peer) {
                                Ok(_) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    if let Ok(permit) = sem.clone().try_acquire_owned() {
                                        let sock = sock.clone();
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            let _ = sock.send_to(&resp, peer).await;
                                        });
                                    }
                                }
                                Err(_) => {}
                            }
                        }
                        continue;
                    }
                    SyncWireOutcome::NeedsAsync => {}
                }
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    continue;
                };
                let data = buf[..n].to_vec();
                let sock = sock.clone();
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(res) = resolver.handle_bytes_meta(&data, peer.ip()).await {
                        let resp = finalize_udp_response(res);
                        if !resp.is_empty() {
                            let _ = sock.send_to(&resp, peer).await;
                        }
                    }
                });
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn serve_udp_pktinfo(
    sock: Arc<UdpSocket>,
    resolver: Resolver,
    acl: Arc<ArcSwap<AclSnapshot>>,
    mut stop: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_UDP_INFLIGHT));
    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = pktinfo::recv_with_pktinfo(&sock, &mut buf) => {
                let Ok((n, peer, info)) = r else { continue };
                warren_observability::metrics::global().transport(Transport::Udp);
                // Drop ACL-rejected and rate-limited packets before allocating or spawning.
                if !acl.load().allows(peer.ip()) {
                    continue;
                }
                if resolver.ratelimit().enabled()
                    && let Some(action) = resolver.ratelimit().check(peer.ip())
                {
                    if let Some(resp) = warren_dns_data::ratelimit::respond(action, &buf[..n], false) {
                        let _ = pktinfo::send_with_pktinfo(&sock, &resp, peer, info).await;
                    }
                    continue;
                }
                // Synchronous inline fast path: zero packet copy, zero semaphore permit, zero spawn.
                match resolver.try_handle_bytes_sync(&buf[..n], peer.ip(), Transport::Udp) {
                    SyncWireOutcome::Done(None) => continue,
                    SyncWireOutcome::Done(Some(res)) => {
                        let resp = finalize_udp_response(res);
                        if !resp.is_empty() {
                            match pktinfo::try_send_with_pktinfo(&sock, &resp, peer, info) {
                                Ok(_) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    if let Ok(permit) = sem.clone().try_acquire_owned() {
                                        let sock = sock.clone();
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            let _ =
                                                pktinfo::send_with_pktinfo(&sock, &resp, peer, info)
                                                    .await;
                                        });
                                    }
                                }
                                Err(_) => {}
                            }
                        }
                        continue;
                    }
                    SyncWireOutcome::NeedsAsync => {}
                }
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    continue;
                };
                let data = buf[..n].to_vec();
                let sock = sock.clone();
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(res) = resolver.handle_bytes_meta(&data, peer.ip()).await {
                        let resp = finalize_udp_response(res);
                        if !resp.is_empty() {
                            let _ = pktinfo::send_with_pktinfo(&sock, &resp, peer, info).await;
                        }
                    }
                });
            }
        }
    }
}

fn truncate(resp: &[u8]) -> Vec<u8> {
    match hickory_proto::op::Message::from_vec(resp) {
        Ok(m) => m.truncate().to_vec().unwrap_or_default(),
        Err(_) => vec![],
    }
}

async fn write_all_vectored<W: AsyncWriteExt + Unpin>(
    s: &mut W,
    hdr: &[u8; 2],
    body: &[u8],
) -> std::io::Result<()> {
    let mut written = 0usize;
    let total = hdr.len() + body.len();
    while written < total {
        let n = if written < hdr.len() {
            let slices = [
                std::io::IoSlice::new(&hdr[written..]),
                std::io::IoSlice::new(body),
            ];
            s.write_vectored(&slices).await?
        } else {
            s.write(&body[written - hdr.len()..]).await?
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write zero byte into writer",
            ));
        }
        written += n;
    }
    Ok(())
}

enum TcpOut {
    Single(Vec<u8>),
    Batch(Vec<Vec<u8>>),
}

async fn write_tcp_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, resp: &[u8]) -> bool {
    let Ok(resp_len) = u16::try_from(resp.len()) else {
        return false;
    };
    let hdr = resp_len.to_be_bytes();
    let res = tokio::time::timeout(TCP_IO_TIMEOUT, async {
        write_all_vectored(writer, &hdr, resp).await?;
        writer.flush().await
    })
    .await;
    matches!(res, Ok(Ok(())))
}

/// Tracks active TCP connections per client IP so a single host cannot exhaust the global cap.
struct PerIpTcpLimiter {
    counts: std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>,
    max_per_ip: usize,
}

struct PerIpTcpGuard {
    limiter: Arc<PerIpTcpLimiter>,
    ip: IpAddr,
}

impl PerIpTcpLimiter {
    fn new(max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            counts: std::sync::Mutex::new(std::collections::HashMap::new()),
            max_per_ip,
        })
    }

    fn normalize_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            c => c,
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerIpTcpGuard> {
        let ip = Self::normalize_ip(ip);
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = counts.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(PerIpTcpGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for PerIpTcpGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.ip) {
            if *count <= 1 {
                counts.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

fn tcp_idle_timeout(global_sem: &Semaphore) -> Duration {
    // RFC 7766 §6.2.3: shorten idle timeout under load when active connections exceed half the cap.
    if global_sem.available_permits() < MAX_TCP_CONNS / 2 {
        TCP_IDLE_TIMEOUT_BUSY
    } else {
        TCP_IDLE_TIMEOUT
    }
}

async fn serve_tcp(l: TcpListener, resolver: Resolver, mut stop: watch::Receiver<bool>) {
    let sem = Arc::new(Semaphore::new(MAX_TCP_CONNS));
    let per_ip = PerIpTcpLimiter::new(MAX_TCP_CONNS_PER_IP);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((s, peer)) = r else { continue };
                let Some(ip_guard) = per_ip.try_acquire(peer.ip()) else {
                    drop(s);
                    continue;
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(ip_guard);
                    drop(s);
                    continue;
                };
                let resolver = resolver.clone();
                let global_sem = Arc::clone(&sem);
                tokio::spawn(async move {
                    let _ip_guard = ip_guard;
                    let _permit = permit;
                    // RFC 7766 §6.2.1.1: pipeline queries concurrently and write responses
                    // out-of-order as soon as each query resolves. Multi-frame AXFR/IXFR
                    // batches are written contiguously without interleaving.
                    let (mut reader, mut writer) = s.into_split();
                    let (wtx, mut wrx) = tokio::sync::mpsc::channel::<TcpOut>(TCP_MAX_INFLIGHT);
                    let writer_task = tokio::spawn(async move {
                        while let Some(out) = wrx.recv().await {
                            match out {
                                TcpOut::Single(resp) => {
                                    if !write_tcp_frame(&mut writer, &resp).await {
                                        return;
                                    }
                                }
                                TcpOut::Batch(frames) => {
                                    for resp in frames {
                                        if !write_tcp_frame(&mut writer, &resp).await {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    });
                    let conn_sem = Arc::new(Semaphore::new(TCP_MAX_INFLIGHT));
                    loop {
                        if wtx.is_closed() {
                            break;
                        }
                        let idle_timeout = tcp_idle_timeout(&global_sem);
                        let Ok(Ok(len)) = tokio::time::timeout(idle_timeout, reader.read_u16()).await else {
                            break;
                        };
                        if len < 12 {
                            break;
                        }
                        let mut buf = vec![0u8; len as usize];
                        if !matches!(
                            tokio::time::timeout(TCP_IO_TIMEOUT, reader.read_exact(&mut buf)).await,
                            Ok(Ok(_))
                        ) {
                            break;
                        }
                        let Ok(q_permit) = conn_sem.clone().acquire_owned().await else {
                            break;
                        };
                        warren_observability::metrics::global().transport(warren_observability::metrics::Transport::Tcp);
                        let resolver = resolver.clone();
                        let wtx = wtx.clone();
                        tokio::spawn(async move {
                            let _q_permit = q_permit;
                            if resolver.zones().is_active() && Resolver::is_transfer_query(&buf) {
                                let ip = peer.ip();
                                let frames = tokio::task::spawn_blocking(move || {
                                    resolver.handle_transfer(ip, &buf)
                                })
                                .await
                                .ok()
                                .flatten();
                                if let Some(frames) = frames {
                                    let _ = wtx.send(TcpOut::Batch(frames)).await;
                                }
                                return;
                            }
                            let resp = if resolver.ratelimit().enabled() {
                                resolver.handle_bytes_limited(peer.ip(), &buf, true).await
                            } else {
                                resolver.handle_bytes(peer.ip(), &buf).await
                            };
                            if let Some(resp) = resp {
                                let _ = wtx.send(TcpOut::Single(resp)).await;
                            }
                        });
                    }
                    drop(wtx);
                    let _ = writer_task.await;
                });
            }
        }
    }
}

async fn list_refresher(server: Arc<Server>, mut stop: watch::Receiver<bool>) {
    let notify = server.list_refresh_notify.clone();
    loop {
        let cfg = server.resolver.config();
        blocking::refresh_all(
            server.resolver.blocker(),
            &cfg.blocking,
            &cfg.server.state_dir,
        )
        .await;
        let interval = Duration::from_secs(server.resolver.config().blocking.refresh_secs.max(60));
        tokio::select! {
            _ = stop.changed() => return,
            _ = notify.notified() => {}
            _ = tokio::time::sleep(interval) => {}
        }
    }
}

/// Feed the dashboard latency sparkline (`/api/v1/stats` `query_latency.series`).
async fn latency_sampler(mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(
        warren_observability::metrics::LATENCY_SAMPLE_SECS,
    ));
    tick.tick().await;
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => warren_observability::metrics::global().sample_latency(now_unix()),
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
                    && let Err(e) = server.save_cache_async().await
                {
                    tracing::warn!("periodic cache persist failed: {e:#}");
                }
            }
        }
    }
}

async fn recursor_reprimer(server: Arc<Server>, mut stop: watch::Receiver<bool>) {
    loop {
        let interval = server
            .resolver
            .recursor()
            .filter(|r| r.prime_enabled() && r.reprime_interval_secs() > 0)
            .map(|r| Duration::from_secs(r.reprime_interval_secs().max(60)));
        match interval {
            Some(dur) => {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = server.recursor_reconfigured.notified() => continue,
                    _ = tokio::time::sleep(dur) => {
                        if let Some(rec) = server.resolver.recursor()
                            && rec.prime_enabled()
                            && rec.reprime_interval_secs() > 0
                        {
                            tokio::select! {
                                _ = stop.changed() => return,
                                (ok, total, elapsed_ms) = rec.reprime() => {
                                    tracing::info!(
                                        ok,
                                        failed = total.saturating_sub(ok),
                                        elapsed_ms,
                                        "periodic recursor re-priming completed"
                                    );
                                }
                            }
                        }
                    }
                }
            }
            None => {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = server.recursor_reconfigured.notified() => continue,
                }
            }
        }
    }
}

async fn dnscrypt_cert_refresher(mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(600));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {
                tokio::select! {
                    _ = stop.changed() => return,
                    (ok, errs) = warren_upstream::stamp::refresh_dnscrypt_certs(false) => {
                        if ok > 0 || errs > 0 {
                            tracing::debug!(
                                ok,
                                errors = errs,
                                "proactive DNSCrypt certificate refresh finished"
                            );
                        }
                    }
                }
            }
        }
    }
}

/// Background authoritative zone daemon: secondary AXFR/IXFR pulls, primary NOTIFY fan-out,
/// periodic SOA refresh scheduling, and automatic DNSSEC RRSIG re-signing.
async fn zone_daemon(
    server: Arc<Server>,
    mut events: tokio::sync::mpsc::UnboundedReceiver<warren_pipeline::ZoneEvent>,
    mut stop: watch::Receiver<bool>,
) {
    use std::collections::{HashMap, HashSet};

    use warren_config::ZoneKind;
    use warren_pipeline::ZoneEvent;

    let (pull_done_tx, mut pull_done_rx) =
        tokio::sync::mpsc::unbounded_channel::<(String, Result<u32, String>)>();
    let mut in_flight: HashSet<String> = HashSet::new();
    let mut pending_pull: HashSet<String> = HashSet::new();
    let mut next_refresh: HashMap<String, u64> = HashMap::new();

    let spawn_pull =
        |zone_key: String, in_flight: &mut HashSet<String>, pending_pull: &mut HashSet<String>| {
            if !in_flight.insert(zone_key.clone()) {
                pending_pull.insert(zone_key);
                return;
            }
            let resolver = server.resolver.clone();
            let done_tx = pull_done_tx.clone();
            tokio::spawn(async move {
                let state_dir = resolver.config().server.state_dir;
                let tsig = resolver.tsig();
                let res = warren_zones::transfer::pull_zone_by_key(
                    resolver.zones(),
                    &tsig,
                    &zone_key,
                    &state_dir,
                )
                .await
                .map_err(|e| format!("{e:#}"));
                let _ = done_tx.send((zone_key, res));
            });
        };

    let spawn_notify = |zone_key: String| {
        let Some(zone) = server
            .resolver
            .zones()
            .get_zone_by_key(&zone_key)
            .or_else(|| server.resolver.zones().get_zone(&zone_key))
        else {
            return;
        };
        if !zone.config.enabled || zone.config.also_notify.is_empty() {
            return;
        }
        let tsig = server.resolver.tsig();
        let resolver = server.resolver.clone();
        tokio::spawn(async move {
            let results = warren_zones::transfer::send_notify(&zone, &tsig).await;
            resolver.record_zone_notify(&zone.zone_key(), now_unix());
            for (addr, res) in results {
                match res {
                    Ok(()) => tracing::debug!(zone = %zone.apex, %addr, "NOTIFY acknowledged"),
                    Err(e) => {
                        tracing::warn!(zone = %zone.apex, %addr, error = %e, "NOTIFY failed")
                    }
                }
            }
        });
    };

    let check_dnssec_resign = |bump_serial: bool| {
        let now = now_unix();
        let state_dir = server.resolver.config().server.state_dir;
        for zone in server.resolver.zones().list_zones() {
            if !zone.config.enabled || zone.kind != ZoneKind::Primary || !zone.config.dnssec.enabled
            {
                continue;
            }
            if !warren_zones::dnssec::needs_resign(&zone, now) {
                continue;
            }
            let zkey = zone.zone_key();
            if bump_serial && let Err(e) = server.resolver.zones().bump_serial_by_key(&zkey) {
                tracing::warn!(zone = %zkey, error = %e, "failed to bump SOA serial before DNSSEC re-sign");
                continue;
            }
            match warren_zones::dnssec::sign_and_apply_by_key(
                server.resolver.zones(),
                &zkey,
                &state_dir,
                now,
            ) {
                Ok(_) => {
                    tracing::info!(zone = %zkey, "re-signed DNSSEC primary zone");
                    if bump_serial {
                        spawn_notify(zkey);
                    }
                }
                Err(e) => {
                    tracing::error!(zone = %zkey, error = %e, "DNSSEC zone re-sign failed");
                }
            }
        }
    };

    let reconcile = |in_flight: &mut HashSet<String>,
                     pending_pull: &mut HashSet<String>,
                     next_refresh: &mut HashMap<String, u64>| {
        let now = now_unix();
        let zones = server.resolver.zones().list_zones();
        let active_secondaries: HashSet<String> = zones
            .iter()
            .filter(|z| z.config.enabled && z.kind == ZoneKind::Secondary)
            .map(|z| z.zone_key())
            .collect();
        next_refresh.retain(|k, _| active_secondaries.contains(k));

        for zone in zones {
            if !zone.config.enabled || zone.kind != ZoneKind::Secondary {
                continue;
            }
            let zkey = zone.zone_key();
            match zone.last_refreshed_unix {
                None => {
                    spawn_pull(zkey, in_flight, pending_pull);
                }
                Some(ts) => {
                    let refresh = zone
                        .soa()
                        .map(|s| u64::try_from(s.refresh).unwrap_or(3600))
                        .unwrap_or(3600)
                        .max(10);
                    if now.saturating_sub(ts) >= refresh {
                        spawn_pull(zkey, in_flight, pending_pull);
                    } else {
                        next_refresh
                            .entry(zkey)
                            .or_insert_with(|| ts.saturating_add(refresh));
                    }
                }
            }
        }
        check_dnssec_resign(false);
    };

    reconcile(&mut in_flight, &mut pending_pull, &mut next_refresh);

    let mut tick = tokio::time::interval(Duration::from_secs(30));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await; // consume initial immediate tick

    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = server.zones_reconfigured.notified() => {
                reconcile(&mut in_flight, &mut pending_pull, &mut next_refresh);
            }
            maybe_ev = events.recv() => {
                let Some(ev) = maybe_ev else { return };
                match ev {
                    ZoneEvent::PullSecondary(zkey) => {
                        spawn_pull(zkey, &mut in_flight, &mut pending_pull);
                    }
                    ZoneEvent::NotifySecondaries(zkey) => {
                        spawn_notify(zkey);
                    }
                }
            }
            maybe_done = pull_done_rx.recv() => {
                let Some((zkey, res)) = maybe_done else { return };
                in_flight.remove(&zkey);
                let now = now_unix();
                match res {
                    Ok(serial) => {
                        tracing::info!(zone = %zkey, serial, "secondary zone synced");
                        server.resolver.record_zone_sync(&zkey, Some(now), None);
                        let refresh = server
                            .resolver
                            .zones()
                            .get_zone_by_key(&zkey)
                            .and_then(|z| z.soa().map(|s| u64::try_from(s.refresh).unwrap_or(3600)))
                            .unwrap_or(3600)
                            .max(10);
                        next_refresh.insert(zkey.clone(), now.saturating_add(refresh));
                    }
                    Err(err) => {
                        tracing::warn!(zone = %zkey, error = %err, "secondary zone pull failed");
                        server.resolver.record_zone_sync(&zkey, None, Some(err));
                        let retry = server
                            .resolver
                            .zones()
                            .get_zone_by_key(&zkey)
                            .and_then(|z| z.soa().map(|s| u64::try_from(s.retry).unwrap_or(600)))
                            .unwrap_or(60)
                            .max(5);
                        next_refresh.insert(zkey.clone(), now.saturating_add(retry));
                    }
                }
                if pending_pull.remove(&zkey) {
                    spawn_pull(zkey, &mut in_flight, &mut pending_pull);
                }
            }
            _ = tick.tick() => {
                let now = now_unix();
                for zone in server.resolver.zones().list_zones() {
                    if !zone.config.enabled || zone.kind != ZoneKind::Secondary {
                        continue;
                    }
                    let zkey = zone.zone_key();
                    if next_refresh.get(&zkey).copied().unwrap_or(0) <= now {
                        spawn_pull(zkey, &mut in_flight, &mut pending_pull);
                    }
                }
                check_dnssec_resign(true);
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
                    warren_observability::alerts::fire(
                        &key,
                        format!("Provider {name} failing"),
                        format!("state {}: {}", st.state, st.last_error.unwrap_or_default()),
                        warren_observability::alerts::Priority::High,
                    );
                }
            } else if st.state == "ok" && bad.remove(&name) {
                warren_observability::alerts::resolved(&key);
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
struct PluginServices(warren_pipeline::WeakResolver);

impl warren_plugins::hot::HostServices for PluginServices {
    fn resolve(
        &self,
        name: String,
        qtype: u16,
    ) -> futures::future::BoxFuture<'static, Result<Vec<warren_plugins::hot::DnsRecord>, String>>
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
                    Ok(warren_pipeline::to_plugin_records(&m.answers)
                        .into_iter()
                        .map(|r| warren_plugins::hot::DnsRecord {
                            name: r.name,
                            rtype: r.rtype,
                            ttl: r.ttl,
                            data: r.data,
                        })
                        .collect())
                }
                rc => Err(rc.to_string()),
            }
        })
    }

    fn node(&self) -> warren_plugins::hot::NodeInfo {
        warren_plugins::hot::NodeInfo {
            name: warren_plugins::hot::node_name(),
            vrrp_state: warren_observability::metrics::global().current_vrrp_state(),
            config_hash: self
                .0
                .upgrade()
                .map(|r| crate::cluster::config_hash(&r.config()))
                .unwrap_or_default(),
        }
    }
}

/// Render the full `/metrics` exposition, assembling live gauges from `resolver`,
/// upstream scoreboard/DNSSEC/recursor, rate limiter, predictive cache, and WASM plugins.
pub fn render_metrics_with(
    metrics: &warren_observability::metrics::Metrics,
    resolver: Option<&Resolver>,
    providers: &[warren_observability::metrics::ProviderMetric],
    config_hash: &str,
    uptime_secs: u64,
) -> String {
    let resolver_input = resolver.map(|r| {
        let c = r.cache().stats();
        let bs = r.blocker().stats();
        let a = r.adaptive_ttl();
        warren_observability::metrics::ResolverScrapeInput {
            cache: warren_observability::metrics::CacheScrapeMetric {
                entries: c.entries,
                hits: c.hits,
                stale_hits: c.stale_hits,
                misses: c.misses,
            },
            rewrites_len: r.rewrites().len(),
            rewrites_suppressed: r.rewrites().suppressed_by_provider(),
            blocklist: warren_observability::metrics::BlocklistScrapeMetric {
                lists: bs
                    .lists
                    .iter()
                    .map(
                        |l| warren_observability::metrics::BlocklistListScrapeMetric {
                            name: l.name.clone(),
                            entries: l.entries,
                            raw: l.raw,
                            unique: l.unique,
                            skipped: l.skipped.clone(),
                        },
                    )
                    .collect(),
                raw_total: bs.raw_total,
                unique: bs.unique,
                pruned: bs.pruned,
                stored: bs.stored,
                table_bytes: bs.table_bytes,
                arena_bytes: bs.arena_bytes,
                mask_bytes: bs.mask_bytes,
                build_ms: bs.build_ms,
            },
            adaptive_extended_total: a.extended_total.load(std::sync::atomic::Ordering::Relaxed),
            adaptive_hot_pairs: a.enabled().then(|| a.hot_pairs()),
        }
    });
    let input = warren_observability::metrics::MetricsScrapeInput {
        resolver: resolver_input,
        predictive_prefetched_total: warren_dns_data::cache::predict::prefetched_total(),
        predictive_hits_total: warren_dns_data::cache::predict::hits_total(),
    };
    metrics.render_core(
        &input,
        providers,
        config_hash,
        uptime_secs,
        |o| {
            warren_upstream::score::board().render(o);
            warren_upstream::dnssec::render(o);
            resolution_metrics::upstream(o, &warren_upstream::diagnostics());
            if let Some(r) = resolver {
                resolution_metrics::cache(o, &r.cache_diagnostics());
                resolution_metrics::retry(o, &r.retry_diagnostics());
                if let Some(rec) = r.recursor() {
                    warren_upstream::recursor::render(o, &rec.snapshot());
                }
                r.ratelimit().render(o);
            }
        },
        |o| {
            warren_plugins::runtime::render_metrics(o);
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_wildcard_pktinfo_loopback_preserves_egress_ip() {
        let srv = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        pktinfo::enable(&srv).unwrap();
        let port = srv.local_addr().unwrap().port();
        // Linux routes all of 127.0.0.0/8 on loopback; sending to 127.0.0.2 tests that a
        // wildcard 0.0.0.0 socket replies from the exact destination IP (127.0.0.2), not 127.0.0.1.
        let target: SocketAddr = format!("127.0.0.2:{port}").parse().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"ping", target).await.unwrap();

        let mut buf = [0u8; 64];
        let (n, peer, info) = tokio::time::timeout(
            Duration::from_secs(2),
            pktinfo::recv_with_pktinfo(&srv, &mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..n], b"ping");
        let Some(pktinfo::PktInfo::V4(v4)) = info else {
            panic!("expected IPv4 PktInfo on wildcard socket");
        };
        assert_eq!(
            std::net::Ipv4Addr::from(u32::from_be(v4.ipi_spec_dst.s_addr)),
            std::net::Ipv4Addr::new(127, 0, 0, 2)
        );

        pktinfo::try_send_with_pktinfo(&srv, b"pong-sync", peer, info).unwrap();
        let mut rbuf = [0u8; 64];
        let (rn, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..rn], b"pong-sync");
        assert_eq!(from, target);

        pktinfo::send_with_pktinfo(&srv, b"pong", peer, info)
            .await
            .unwrap();

        let (rn, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..rn], b"pong");
        assert_eq!(from, target);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn udp_sync_fast_path_answers_cache_hits_plain_and_pktinfo() {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::{RData, Record};

        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = up.recv_from(&mut buf).await {
                if let Ok(req) = Message::from_vec(&buf[..n]) {
                    let mut resp =
                        Message::new(req.id, MessageType::Response, req.metadata.op_code);
                    resp.metadata.recursion_desired = true;
                    resp.metadata.recursion_available = true;
                    if let Some(q) = req.queries.first() {
                        resp.add_query(q.clone());
                        resp.add_answer(Record::from_rdata(
                            q.name.clone(),
                            300,
                            RData::A(std::net::Ipv4Addr::new(198, 51, 100, 42).into()),
                        ));
                    }
                    let _ = up.send_to(&resp.to_vec().unwrap(), peer).await;
                }
            }
        });

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let d =
            std::env::temp_dir().join(format!("warren-udp-sync-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let cfg_path = d.join("warren.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{ "listen": ["127.0.0.1:0", "0.0.0.0:0"], "http_listen": null, "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://{up_addr}"], "timeout_ms": 2000, "dnssec_check": {{ "enabled": false }} }},
  "cache": {{ "enabled": true }}
}}"#,
                d = d.display()
            ),
        )
        .unwrap();

        let server = Server::start_with(
            Config::load(&cfg_path).unwrap(),
            Some(cfg_path),
            ServerHooks::default(),
        )
        .await
        .unwrap();
        let plain_addr = server.dns_addrs[0];

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut rbuf = [0u8; 512];

        // 1. Cold miss on plain UDP populates cache via async fallback.
        client
            .send_to(&make_dns_query(0x3001, "cached.example."), plain_addr)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        let m1 = Message::from_vec(&rbuf[..n]).unwrap();
        assert_eq!(m1.id, 0x3001);
        assert_eq!(m1.answers.len(), 1);
        assert_eq!(server.resolver.cache().stats().misses, 1);

        // 2. Warm hit on plain UDP takes the inline synchronous fast path.
        client
            .send_to(&make_dns_query(0x3002, "cached.example."), plain_addr)
            .await
            .unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        let m2 = Message::from_vec(&rbuf[..n]).unwrap();
        assert_eq!(m2.id, 0x3002);
        assert_eq!(m2.answers.len(), 1);
        assert_eq!(server.resolver.cache().stats().hits, 1);
        assert_eq!(server.resolver.cache().stats().misses, 1);

        // 3. Warm hit on wildcard IP_PKTINFO UDP also answers inline and preserves egress IP.
        #[cfg(target_os = "linux")]
        {
            let wildcard_port = server.dns_addrs[1].port();
            let pktinfo_target: SocketAddr = format!("127.0.0.2:{wildcard_port}").parse().unwrap();
            client
                .send_to(&make_dns_query(0x3003, "cached.example."), pktinfo_target)
                .await
                .unwrap();
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rbuf))
                    .await
                    .unwrap()
                    .unwrap();
            let m3 = Message::from_vec(&rbuf[..n]).unwrap();
            assert_eq!(m3.id, 0x3003);
            assert_eq!(m3.answers.len(), 1);
            assert_eq!(from, pktinfo_target);
            assert_eq!(server.resolver.cache().stats().hits, 2);
            assert_eq!(server.resolver.cache().stats().misses, 1);
        }

        up_task.abort();
        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&d);
    }

    fn make_dns_query(id: u16, name: &str) -> Vec<u8> {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RecordType};
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        msg.to_vec().unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tcp_pipelining_returns_out_of_order_responses() {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::{RData, Record};

        // Slow fake UDP upstream: waits 150 ms before answering `slow.example.`.
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = up.recv_from(&mut buf).await {
                tokio::time::sleep(Duration::from_millis(150)).await;
                if let Ok(req) = Message::from_vec(&buf[..n]) {
                    let mut resp =
                        Message::new(req.id, MessageType::Response, req.metadata.op_code);
                    resp.metadata.recursion_desired = true;
                    resp.metadata.recursion_available = true;
                    if let Some(q) = req.queries.first() {
                        resp.add_query(q.clone());
                        resp.add_answer(Record::from_rdata(
                            q.name.clone(),
                            60,
                            RData::A(std::net::Ipv4Addr::new(198, 51, 100, 1).into()),
                        ));
                    }
                    let _ = up.send_to(&resp.to_vec().unwrap(), peer).await;
                }
            }
        });

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let d =
            std::env::temp_dir().join(format!("warren-tcp-pipe-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let cfg_path = d.join("warren.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://{up_addr}"], "timeout_ms": 2000, "dnssec_check": {{ "enabled": false }} }},
  "cache": {{ "enabled": false }},
  "rewrites": [{{ "name": "fast.example", "answer": ["192.0.2.1"] }}]
}}"#,
                d = d.display()
            ),
        )
        .unwrap();

        let server = Server::start_with(
            Config::load(&cfg_path).unwrap(),
            Some(cfg_path),
            ServerHooks::default(),
        )
        .await
        .unwrap();
        let dns_addr = server.dns_addrs[0];

        let mut stream = tokio::net::TcpStream::connect(dns_addr).await.unwrap();
        let q_slow = make_dns_query(0x1111, "slow.example.");
        let q_fast = make_dns_query(0x2222, "fast.example.");

        // Write both queries back-to-back on the same TCP stream (pipelining).
        let mut payload = Vec::new();
        payload.extend_from_slice(&(q_slow.len() as u16).to_be_bytes());
        payload.extend_from_slice(&q_slow);
        payload.extend_from_slice(&(q_fast.len() as u16).to_be_bytes());
        payload.extend_from_slice(&q_fast);
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();

        async fn read_msg(s: &mut tokio::net::TcpStream) -> Message {
            let len = tokio::time::timeout(Duration::from_secs(2), s.read_u16())
                .await
                .unwrap()
                .unwrap();
            let mut buf = vec![0u8; len as usize];
            tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut buf))
                .await
                .unwrap()
                .unwrap();
            Message::from_vec(&buf).unwrap()
        }

        let first = read_msg(&mut stream).await;
        let second = read_msg(&mut stream).await;

        assert_eq!(first.id, 0x2222, "fast query must arrive before slow query");
        assert_eq!(second.id, 0x1111, "slow query must arrive second");

        drop(stream);
        up_task.abort();
        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Snapshot of every metric name, type and label set rendered on `/metrics`
    /// (deploy/grafana/warren.json depends on these).
    #[test]
    fn rendered_metric_names_snapshot() {
        use warren_observability::events::{Stage, Trace, TraceStep};
        use warren_observability::metrics::{Metrics, ProviderMetric};

        let m = Metrics::default();
        m.query(
            &Trace {
                name: "x.test".into(),
                qtype: String::new(),
                client: std::net::IpAddr::from([127, 0, 0, 1]),
                group: None,
                steps: vec![TraceStep {
                    stage: Stage::Blocking,
                    decision: "block".into(),
                    rule: None,
                    detail: None,
                }],
                decided_by: Some(Stage::Blocking),
                tags: 0,
            },
            Duration::from_millis(1),
        );
        m.upstream_ok("u", Duration::from_millis(1));
        m.upstream_err("u");
        m.upstream_conn_opened("u");
        m.upstream_conn_reused("u");
        m.upstream_coalesced();
        m.list_updated("l");
        m.list_failed("l");
        m.peer_status("p", true, true);
        m.vrrp_state("master");
        let vf = std::env::temp_dir().join(format!("warren-vrrp-{}.json", std::process::id()));
        m.vrrp_state_persist("backup", &vf);
        let m2 = Metrics::default();
        assert_eq!(m2.vrrp_state_restore(&vf).as_deref(), Some("BACKUP"));
        assert_eq!(m2.current_vrrp_state().as_deref(), Some("BACKUP"));
        std::fs::write(&vf, r#"{"state":"bogus"}"#).unwrap();
        assert_eq!(Metrics::default().vrrp_state_restore(&vf), None);
        std::fs::remove_file(&vf).ok();
        m.vrrp_state("master");
        m.alert(true);
        m.plugin_call("pl", "h", "ok", Duration::from_millis(1));
        m.plugin_log_dropped("pl");
        m.plugin_spool("pl", 1, 2);
        m.plugin_xcall("pl", "p2", "ok");
        m.plugin_skip("pl", "h");
        m.plugin_breaker_trip("pl");
        warren_upstream::score::board().record_ok("u", Duration::from_millis(1));
        warren_upstream::dnssec::record("u", Some(true), String::new(), &Default::default());
        let prov = [ProviderMetric {
            name: "d".into(),
            up: true,
            last_success_unix: Some(1),
            cached_at_unix: Some(1),
        }];
        let out = render_metrics_with(&m, None, &prov, "h", 0);
        let mut lines: Vec<String> = Vec::new();
        for l in out.lines() {
            let line = if let Some(t) = l.strip_prefix("# TYPE ") {
                format!("TYPE {t}")
            } else if l.starts_with('#') {
                continue;
            } else {
                // series name + label keys (values dropped, le kept since buckets are fixed)
                let (series, _) = l.rsplit_once(' ').unwrap();
                let (name, labels) = series.split_once('{').unwrap_or((series, ""));
                if name.starts_with("warren_plugin_")
                    && !name.starts_with("warren_plugin_c")
                    && !name.starts_with("warren_plugin_log")
                    && !name.starts_with("warren_plugin_f")
                    && !name.starts_with("warren_plugin_b")
                {
                    continue;
                }
                let keys: Vec<&str> = labels
                    .trim_end_matches('}')
                    .split(',')
                    .filter(|kv| !kv.is_empty())
                    .map(|kv| {
                        if kv.starts_with("le=") {
                            kv
                        } else {
                            kv.split('=').next().unwrap()
                        }
                    })
                    .collect();
                format!("{name}{{{}}}", keys.join(","))
            };
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
        let got = lines.join("\n");
        let expected =
            include_str!("../../warren-observability/src/metrics_snapshot.txt").trim_end();
        assert_eq!(got, expected, "rendered /metrics shape changed:\n{got}");
    }

    #[test]
    fn render_includes_recursor_metrics_only_in_recursive_mode() {
        let m = warren_observability::metrics::Metrics::default();

        let fwd_cfg = warren_config::Config::from_jsonc(
            r#"{"upstream": {"servers": ["udp://127.0.0.1:5353"]}}"#,
            "fwd.jsonc",
        )
        .unwrap();
        let fwd_resolver = Resolver::new(&fwd_cfg).unwrap();
        let fwd_out = render_metrics_with(&m, Some(&fwd_resolver), &[], "h", 0);
        assert!(!fwd_out.contains("warren_recursor_queries_total"));

        let rec_cfg = warren_config::Config::from_jsonc(
            r#"{"upstream": {"mode": "recursive", "servers": [], "recursor": {"ipv4_only": true}}}"#,
            "rec.jsonc",
        )
        .unwrap();
        let rec_resolver = Resolver::new(&rec_cfg).unwrap();
        let rec_out = render_metrics_with(&m, Some(&rec_resolver), &[], "h", 0);
        assert!(rec_out.contains("warren_recursor_queries_total 0\n"));
        assert!(rec_out.contains("warren_recursor_ipv4_only 1\n"));
    }

    #[test]
    fn per_ip_tcp_limiter_enforces_cap_isolates_peers_and_decrements_on_drop() {
        let limiter = PerIpTcpLimiter::new(MAX_TCP_CONNS_PER_IP);
        let ip_a: IpAddr = "192.0.2.10".parse().unwrap();
        let ip_a_mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        let ip_b: IpAddr = "192.0.2.11".parse().unwrap();

        let mut guards = Vec::new();
        for _ in 0..MAX_TCP_CONNS_PER_IP {
            guards.push(
                limiter
                    .try_acquire(ip_a)
                    .expect("connections up to cap must succeed"),
            );
        }
        assert!(
            limiter.try_acquire(ip_a).is_none(),
            "connection #33 from the same IP must be rejected"
        );
        assert!(
            limiter.try_acquire(ip_a_mapped).is_none(),
            "IPv4-mapped IPv6 form of capped IP must share the same bucket"
        );

        let guard_b = limiter
            .try_acquire(ip_b)
            .expect("different IP must remain allowed while ip_a is capped");

        // Dropping one guard frees one slot for ip_a.
        guards.pop();
        let replacement = limiter
            .try_acquire(ip_a)
            .expect("slot must be available after dropping a guard");
        assert!(limiter.try_acquire(ip_a).is_none());

        drop(replacement);
        drop(guards);
        drop(guard_b);
        assert!(
            limiter.counts.lock().unwrap().is_empty(),
            "map entry must be pruned once all connections for an IP close"
        );
    }

    #[test]
    fn adaptive_tcp_idle_timeout_drops_under_load() {
        let sem = Semaphore::new(MAX_TCP_CONNS);
        assert_eq!(tcp_idle_timeout(&sem), TCP_IDLE_TIMEOUT);

        // Exactly half active => available_permits == MAX_TCP_CONNS / 2 => still normal timeout.
        let half = sem.try_acquire_many((MAX_TCP_CONNS / 2) as u32).unwrap();
        assert_eq!(tcp_idle_timeout(&sem), TCP_IDLE_TIMEOUT);

        // One more connection pushes active > half => short busy timeout.
        let one_more = sem.try_acquire().unwrap();
        assert_eq!(tcp_idle_timeout(&sem), TCP_IDLE_TIMEOUT_BUSY);

        drop(one_more);
        drop(half);
        assert_eq!(tcp_idle_timeout(&sem), TCP_IDLE_TIMEOUT);
    }
}
