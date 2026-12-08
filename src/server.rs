//! Network listeners (UDP/TCP DNS, HTTP health), background jobs and lifecycle.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Notify, Semaphore, broadcast, watch};
use tokio::task::JoinSet;

use crate::blocking;
use crate::config::Config;
use crate::control;
use crate::pipeline::Resolver;
pub use crate::plugins::bg::SseEvent;

const MAX_UDP_INFLIGHT: usize = 4096;
const MAX_TCP_CONNS: usize = 1024;
const TCP_MAX_INFLIGHT: usize = 64;
const MAX_HTTP_CONNS: usize = 512;
const SSE_CHANNEL_CAPACITY: usize = 512;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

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
                if let Ok(sa) = crate::config::parse_addr_or_ip(p) {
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
    pub tls_addrs: crate::tls_listen::Bound,
    /// Dynamic rewrite provider health (Pangolin, Docker).
    pub providers: crate::providers::ProviderStatuses,
    /// WASM plugins (rule providers), hot reloaded with the config.
    pub plugins: crate::plugins::PluginManager,
    /// Peer config sync (`cluster.sync`).
    pub sync: crate::config_sync::ConfigSync,
    /// Built-in local query log ring buffer (`querylog`).
    pub querylog: Arc<crate::querylog::LocalQueryLog>,
    /// Broadcast channel for authenticated SSE live events (`GET /api/v1/events`).
    pub events_tx: broadcast::Sender<SseEvent>,
    acl: Arc<ArcSwap<AclSnapshot>>,
    reload_gen: AtomicU64,
    shutdown: watch::Sender<bool>,
    /// Wake the persistence loop on reload so interval changes do not wait out the old timer.
    cache_reconfigured: tokio::sync::Notify,
    /// Wake the authoritative zone daemon on config reload.
    zones_reconfigured: Arc<tokio::sync::Notify>,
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

    /// Bind all listeners and start background jobs.
    pub async fn start(cfg: Config, config_path: Option<PathBuf>) -> Result<Arc<Self>> {
        cfg.apply_overrides()?;
        let resolver = Resolver::new(&cfg)?;
        let (zone_tx, zone_rx) =
            tokio::sync::mpsc::unbounded_channel::<crate::pipeline::ZoneEvent>();
        resolver.attach_zone_events(zone_tx);
        let acl = Arc::new(ArcSwap::from_pointee(AclSnapshot::from_config(&cfg)));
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
        let querylog = Arc::new(crate::querylog::LocalQueryLog::new(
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
        resolver
            .plugin_hot_set()
            .logs
            .set_privacy(crate::querylog::PrivacyFilter::from_config(&cfg.querylog));
        resolver
            .plugin_hot_set()
            .logs
            .set_local(Some(querylog.clone()));
        resolver.plugin_hot_set().logs.set_sse(events_tx.clone());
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
            querylog,
            events_tx,
            acl,
            reload_gen: AtomicU64::new(0),
            shutdown,
            cache_reconfigured: tokio::sync::Notify::new(),
            zones_reconfigured: Arc::new(tokio::sync::Notify::new()),
            tasks: tokio::sync::Mutex::new(JoinSet::new()),
        });

        if let Some((l, _)) = http_addr {
            tasks.spawn(serve_http(l, server.clone(), rx.clone()));
        }
        let ctl = control::bind(&cfg.server.control_socket)?;
        tasks.spawn(control::serve(ctl, server.clone(), rx.clone()));
        tasks.spawn(list_refresher(server.clone(), rx.clone()));
        tasks.spawn(zone_daemon(server.clone(), zone_rx, rx.clone()));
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
        if cfg.upstream.mode == crate::config::UpstreamMode::Recursive
            && cfg.upstream.recursor.prime
            && let Some(rec) = server.resolver.recursor()
        {
            rec.spawn_prime();
        }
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
        self.resolver.reload(&cfg)?;
        self.zones_reconfigured.notify_one();
        if cfg.upstream.mode == crate::config::UpstreamMode::Recursive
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
        self.resolver
            .plugin_hot_set()
            .logs
            .set_privacy(crate::querylog::PrivacyFilter::from_config(&cfg.querylog));
        self.resolver.plugin_hot_set().logs.refresh_active();
        crate::alerts::configure(&cfg.alerts);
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
                crate::metrics::global().transport(crate::metrics::Transport::Udp);
                // Drop ACL-rejected and rate-limited packets before allocating or spawning.
                if !acl.load().allows(peer.ip()) {
                    continue;
                }
                if resolver.ratelimit().enabled()
                    && let Some(action) = resolver.ratelimit().check(peer.ip())
                {
                    if let Some(resp) = crate::ratelimit::respond(action, &buf[..n], false) {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                    continue;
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
                        let max = usize::from(res.client_udp_max).clamp(512, 1232);
                        let resp = if res.bytes.len() > max {
                            truncate(&res.bytes)
                        } else {
                            res.bytes
                        };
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
                crate::metrics::global().transport(crate::metrics::Transport::Udp);
                // Drop ACL-rejected and rate-limited packets before allocating or spawning.
                if !acl.load().allows(peer.ip()) {
                    continue;
                }
                if resolver.ratelimit().enabled()
                    && let Some(action) = resolver.ratelimit().check(peer.ip())
                {
                    if let Some(resp) = crate::ratelimit::respond(action, &buf[..n], false) {
                        let _ = pktinfo::send_with_pktinfo(&sock, &resp, peer, info).await;
                    }
                    continue;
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
                        let max = usize::from(res.client_udp_max).clamp(512, 1232);
                        let resp = if res.bytes.len() > max {
                            truncate(&res.bytes)
                        } else {
                            res.bytes
                        };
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

async fn serve_tcp(l: TcpListener, resolver: Resolver, mut stop: watch::Receiver<bool>) {
    let sem = Arc::new(Semaphore::new(MAX_TCP_CONNS));
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((s, peer)) = r else { continue };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(s);
                    continue;
                };
                let resolver = resolver.clone();
                tokio::spawn(async move {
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
                        let Ok(Ok(len)) = tokio::time::timeout(TCP_IDLE_TIMEOUT, reader.read_u16()).await else {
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
                        crate::metrics::global().transport(crate::metrics::Transport::Tcp);
                        let resolver = resolver.clone();
                        let wtx = wtx.clone();
                        tokio::spawn(async move {
                            let _q_permit = q_permit;
                            if resolver.zones().is_active() && Resolver::is_transfer_query(&buf) {
                                if let Some(frames) = resolver.handle_transfer(peer.ip(), &buf) {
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

async fn serve_http(l: TcpListener, server: Arc<Server>, stop: watch::Receiver<bool>) {
    let api = crate::api::AppState::new(server.clone());
    let api_for_plugins = api.clone();
    let handler: HttpHandler = Arc::new(
        move |method: &http::Method, path: &str, query: Option<&str>, auth: Option<&str>| {
            if let Some(rest) = path.strip_prefix("/plugins/") {
                let (server, api, method, rest, query, auth) = (
                    server.clone(),
                    api_for_plugins.clone(),
                    method.clone(),
                    rest.to_string(),
                    query.map(String::from),
                    auth.map(String::from),
                );
                return Box::pin(async move {
                    plugin_route(
                        &server,
                        Some(&api),
                        &method,
                        &rest,
                        query.as_deref(),
                        auth.as_deref(),
                    )
                    .await
                });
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
        },
    );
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
/// Restricted to `GET` and read-only methods (`crate::api::read_allowed`), and authenticated via
/// `Authorization: Bearer <token>` whenever management API auth is configured.
async fn plugin_route(
    server: &Server,
    api: Option<&crate::api::AppState>,
    http_method: &http::Method,
    rest: &str,
    query: Option<&str>,
    authorization: Option<&str>,
) -> HttpResponse {
    let json = "application/json";
    let err = |status, m: String| (status, json, serde_json::json!({ "error": m }).to_string());
    if *http_method != http::Method::GET {
        return err(
            http::StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed; use GET".into(),
        );
    }
    if let Some(api) = api
        && api.enabled()
        && api.auth().authenticate(authorization).is_none()
    {
        return err(
            http::StatusCode::UNAUTHORIZED,
            "missing or invalid bearer token".into(),
        );
    }
    let Some((name, method)) = rest
        .split_once('/')
        .filter(|(n, m)| !n.is_empty() && !m.is_empty() && !m.contains('/'))
    else {
        return err(
            http::StatusCode::NOT_FOUND,
            "use /plugins/<name>/<method>".into(),
        );
    };
    if !crate::api::read_allowed(&server.resolver.config().api, name, method) {
        return err(
            http::StatusCode::FORBIDDEN,
            format!("method {name}.{method} is not allowed on HTTP /plugins route"),
        );
    }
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

/// Maps a request method, path, query, and optional `Authorization` header to a response.
type HttpHandler = Arc<
    dyn Fn(
            &http::Method,
            &str,
            Option<&str>,
            Option<&str>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = HttpResponse> + Send>>
        + Send
        + Sync,
>;

/// HTTP/1.1 server (hyper) for the health/metrics/API/UI endpoints with keep-alive and bounded concurrency.
async fn serve_http_with(
    l: TcpListener,
    handler: HttpHandler,
    api: Option<Arc<crate::api::AppState>>,
    mut stop: watch::Receiver<bool>,
) {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper_util::rt::{TokioIo, TokioTimer};

    struct FlightGuard {
        in_flight: Arc<AtomicUsize>,
        activity: Arc<Notify>,
    }
    impl Drop for FlightGuard {
        fn drop(&mut self) {
            self.in_flight.fetch_sub(1, Ordering::Release);
            self.activity.notify_one();
        }
    }

    let sem = Arc::new(Semaphore::new(MAX_HTTP_CONNS));
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((s, peer)) = r else { continue };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(s);
                    continue;
                };
                let handler = handler.clone();
                let api = api.clone();
                let mut conn_stop = stop.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let in_flight = Arc::new(AtomicUsize::new(0));
                    let activity = Arc::new(Notify::new());
                    let svc_in_flight = in_flight.clone();
                    let svc_activity = activity.clone();
                    let svc_stop = conn_stop.clone();
                    let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        svc_in_flight.fetch_add(1, Ordering::Acquire);
                        svc_activity.notify_one();
                        let guard = FlightGuard {
                            in_flight: svc_in_flight.clone(),
                            activity: svc_activity.clone(),
                        };
                        let path = req.uri().path();
                        let is_sse = api.is_some() && crate::api::http::is_events_path(path);
                        // Web UI: any non-reserved path when the API state is present and `api.ui` is on.
                        let ui = api.as_ref().is_some_and(|a| !crate::ui::reserved(path) && a.ui_enabled());
                        let api = api.clone().filter(|_| path.starts_with(crate::api::PREFIX));
                        let sse_stop = svc_stop.clone();
                        let auth_hdr = req
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok());
                        let fixed = (api.is_none() && !ui)
                            .then(|| handler(req.method(), path, req.uri().query(), auth_hdr));
                        async move {
                            if is_sse
                                && let Some(api) = api
                            {
                                // Move `guard` into the SSE body so `in_flight` stays > 0 and
                                // HTTP_IDLE_TIMEOUT does not close long-lived SSE streams.
                                return Ok::<hyper::Response<crate::api::http::HttpBody>, std::convert::Infallible>(
                                    crate::api::http::serve_events(&api, req, sse_stop, guard),
                                );
                            }
                            let _guard = guard;
                            if ui {
                                let inm = req
                                    .headers()
                                    .get(http::header::IF_NONE_MATCH)
                                    .and_then(|v| v.to_str().ok());
                                let ae = req
                                    .headers()
                                    .get(http::header::ACCEPT_ENCODING)
                                    .and_then(|v| v.to_str().ok());
                                return Ok::<_, std::convert::Infallible>(
                                    crate::ui::serve(req.method(), req.uri().path(), inm, ae)
                                        .map(http_body_util::Either::Left),
                                );
                            }
                            if let Some(api) = api {
                                return Ok::<_, std::convert::Infallible>(
                                    crate::api::http::serve(&api, req, Some(peer.ip()))
                                        .await
                                        .map(http_body_util::Either::Left),
                                );
                            }
                            let (status, ctype, body) = fixed.expect("set when not api").await;
                            let mut b = hyper::Response::builder()
                                .status(status)
                                .header(http::header::CONTENT_TYPE, ctype)
                                .header("x-content-type-options", "nosniff");
                            if status == http::StatusCode::METHOD_NOT_ALLOWED {
                                b = b.header(http::header::ALLOW, "GET");
                            }
                            Ok(b.body(http_body_util::Either::Left(Full::new(Bytes::from(body))))
                                .expect("valid response"))
                        }
                    });
                    let conn = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(5))
                        .title_case_headers(true)
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(s), svc);
                    tokio::pin!(conn);
                    let idle = tokio::time::sleep(HTTP_IDLE_TIMEOUT);
                    tokio::pin!(idle);
                    loop {
                        tokio::select! {
                            _ = &mut conn => return,
                            _ = conn_stop.changed() => {
                                conn.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(Duration::from_secs(2), &mut conn).await;
                                return;
                            }
                            _ = activity.notified() => {
                                idle.as_mut().reset(tokio::time::Instant::now() + HTTP_IDLE_TIMEOUT);
                            }
                            _ = &mut idle => {
                                if in_flight.load(Ordering::Acquire) == 0 {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_secs(2), &mut conn).await;
                                    return;
                                }
                                idle.as_mut().reset(tokio::time::Instant::now() + HTTP_IDLE_TIMEOUT);
                            }
                        }
                    }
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

/// Background authoritative zone daemon: secondary AXFR/IXFR pulls, primary NOTIFY fan-out,
/// periodic SOA refresh scheduling, and automatic DNSSEC RRSIG re-signing.
async fn zone_daemon(
    server: Arc<Server>,
    mut events: tokio::sync::mpsc::UnboundedReceiver<crate::pipeline::ZoneEvent>,
    mut stop: watch::Receiver<bool>,
) {
    use std::collections::{HashMap, HashSet};

    use crate::config::ZoneKind;
    use crate::pipeline::ZoneEvent;

    let (pull_done_tx, mut pull_done_rx) =
        tokio::sync::mpsc::unbounded_channel::<(String, Result<u32, String>)>();
    let mut in_flight: HashSet<String> = HashSet::new();
    let mut pending_pull: HashSet<String> = HashSet::new();
    let mut next_refresh: HashMap<String, u64> = HashMap::new();

    let spawn_pull = |zone_name: String,
                      in_flight: &mut HashSet<String>,
                      pending_pull: &mut HashSet<String>| {
        if !in_flight.insert(zone_name.clone()) {
            pending_pull.insert(zone_name);
            return;
        }
        let resolver = server.resolver.clone();
        let done_tx = pull_done_tx.clone();
        tokio::spawn(async move {
            let state_dir = resolver.config().server.state_dir;
            let tsig = resolver.tsig();
            let res =
                crate::zones::transfer::pull_zone(resolver.zones(), &tsig, &zone_name, &state_dir)
                    .await
                    .map_err(|e| format!("{e:#}"));
            let _ = done_tx.send((zone_name, res));
        });
    };

    let spawn_notify = |zone_name: String| {
        let Some(zone) = server.resolver.zones().get_zone(&zone_name) else {
            return;
        };
        if !zone.config.enabled || zone.config.also_notify.is_empty() {
            return;
        }
        let tsig = server.resolver.tsig();
        let resolver = server.resolver.clone();
        tokio::spawn(async move {
            let results = crate::zones::transfer::send_notify(&zone, &tsig).await;
            resolver.record_zone_notify(&zone.apex.to_string(), now_unix());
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
            if !crate::zones::dnssec::needs_resign(&zone, now) {
                continue;
            }
            let zname = zone.apex.to_string();
            if bump_serial && let Err(e) = server.resolver.zones().bump_serial(&zname) {
                tracing::warn!(zone = %zname, error = %e, "failed to bump SOA serial before DNSSEC re-sign");
                continue;
            }
            match crate::zones::dnssec::sign_and_apply(
                server.resolver.zones(),
                &zname,
                &state_dir,
                now,
            ) {
                Ok(_) => {
                    tracing::info!(zone = %zname, "re-signed DNSSEC primary zone");
                    if bump_serial {
                        spawn_notify(zname);
                    }
                }
                Err(e) => {
                    tracing::error!(zone = %zname, error = %e, "DNSSEC zone re-sign failed");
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
            .map(|z| z.apex.to_string())
            .collect();
        next_refresh.retain(|k, _| active_secondaries.contains(k));

        for zone in zones {
            if !zone.config.enabled || zone.kind != ZoneKind::Secondary {
                continue;
            }
            let zname = zone.apex.to_string();
            match zone.last_refreshed_unix {
                None => {
                    spawn_pull(zname, in_flight, pending_pull);
                }
                Some(ts) => {
                    let refresh = zone
                        .soa()
                        .map(|s| u64::try_from(s.refresh).unwrap_or(3600))
                        .unwrap_or(3600)
                        .max(10);
                    if now.saturating_sub(ts) >= refresh {
                        spawn_pull(zname, in_flight, pending_pull);
                    } else {
                        next_refresh
                            .entry(zname)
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
                    ZoneEvent::PullSecondary(zname) => {
                        spawn_pull(zname, &mut in_flight, &mut pending_pull);
                    }
                    ZoneEvent::NotifySecondaries(zname) => {
                        spawn_notify(zname);
                    }
                }
            }
            maybe_done = pull_done_rx.recv() => {
                let Some((zname, res)) = maybe_done else { return };
                in_flight.remove(&zname);
                let now = now_unix();
                match res {
                    Ok(serial) => {
                        tracing::info!(zone = %zname, serial, "secondary zone synced");
                        server.resolver.record_zone_sync(&zname, Some(now), None);
                        let refresh = server
                            .resolver
                            .zones()
                            .get_zone(&zname)
                            .and_then(|z| z.soa().map(|s| u64::try_from(s.refresh).unwrap_or(3600)))
                            .unwrap_or(3600)
                            .max(10);
                        next_refresh.insert(zname.clone(), now.saturating_add(refresh));
                    }
                    Err(err) => {
                        tracing::warn!(zone = %zname, error = %err, "secondary zone pull failed");
                        server.resolver.record_zone_sync(&zname, None, Some(err));
                        let retry = server
                            .resolver
                            .zones()
                            .get_zone(&zname)
                            .and_then(|z| z.soa().map(|s| u64::try_from(s.retry).unwrap_or(600)))
                            .unwrap_or(60)
                            .max(5);
                        next_refresh.insert(zname.clone(), now.saturating_add(retry));
                    }
                }
                if pending_pull.remove(&zname) {
                    spawn_pull(zname, &mut in_flight, &mut pending_pull);
                }
            }
            _ = tick.tick() => {
                let now = now_unix();
                for zone in server.resolver.zones().list_zones() {
                    if !zone.config.enabled || zone.kind != ZoneKind::Secondary {
                        continue;
                    }
                    let zname = zone.apex.to_string();
                    if next_refresh.get(&zname).copied().unwrap_or(0) <= now {
                        spawn_pull(zname, &mut in_flight, &mut pending_pull);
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
        let handler: HttpHandler = Arc::new(
            |_m: &http::Method, p: &str, _q: Option<&str>, _a: Option<&str>| {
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
            },
        );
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
        assert!(
            out.to_ascii_lowercase()
                .contains("x-content-type-options: nosniff"),
            "{out}"
        );
        assert!(out.ends_with("{\"error\":\"not found\"}"), "{out}");
    }

    #[tokio::test]
    async fn http_keep_alive_reuses_connection() {
        let (addr, _tx) = start().await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /health HTTP/1.1\r\nHost: a\r\n\r\nGET /health HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert_eq!(out.matches("HTTP/1.1 200 OK").count(), 2, "{out}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn plugin_route_enforces_method_auth_and_read_allowlist() {
        let d = std::env::temp_dir().join(format!(
            "warren-srv-plugroute-{}-{}",
            std::process::id(),
            crate::api::auth::random_hex(4)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("tok"), "secret-tok-1\n").unwrap();
        let cfg_path = d.join("warren.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }},
  "api": {{
    "tokens": [{{ "name": "reader", "secret": {{ "file": "tok" }} }}]
  }}
}}"#,
                d = d.display()
            ),
        )
        .unwrap();
        let server = Server::start(Config::load(&cfg_path).unwrap(), Some(cfg_path.clone()))
            .await
            .unwrap();
        let api = crate::api::AppState::new(server.clone());

        // Non-GET rejected with 405.
        let (st, _, _) = plugin_route(
            &server,
            Some(&api),
            &http::Method::POST,
            "devices/list",
            None,
            Some("Bearer secret-tok-1"),
        )
        .await;
        assert_eq!(st, http::StatusCode::METHOD_NOT_ALLOWED);

        // Missing or bad token rejected with 401 when API auth is enabled.
        let (st, _, _) = plugin_route(
            &server,
            Some(&api),
            &http::Method::GET,
            "devices/list",
            None,
            None,
        )
        .await;
        assert_eq!(st, http::StatusCode::UNAUTHORIZED);
        let (st, _, _) = plugin_route(
            &server,
            Some(&api),
            &http::Method::GET,
            "devices/list",
            None,
            Some("Bearer wrong"),
        )
        .await;
        assert_eq!(st, http::StatusCode::UNAUTHORIZED);

        // Mutating / non-allowlisted methods rejected with 403 even with a valid token.
        for path in [
            "devices/forget",
            "devices/label",
            "config-history/show",
            "config-history/rollback",
        ] {
            let (st, _, _) = plugin_route(
                &server,
                Some(&api),
                &http::Method::GET,
                path,
                None,
                Some("Bearer secret-tok-1"),
            )
            .await;
            assert_eq!(st, http::StatusCode::FORBIDDEN, "{path}");
        }

        // Allowlisted read method passes gate and reaches plugin dispatch (404 not running).
        let (st, _, _) = plugin_route(
            &server,
            Some(&api),
            &http::Method::GET,
            "insights/summary",
            Some("since=1h"),
            Some("Bearer secret-tok-1"),
        )
        .await;
        assert_eq!(st, http::StatusCode::NOT_FOUND);

        // Secret rotation on disk takes effect immediately after `server.reload()` even though
        // `ApiConfig` itself is unchanged.
        std::fs::write(d.join("tok"), "secret-tok-2\n").unwrap();
        server.reload().await.unwrap();
        assert!(
            api.auth()
                .authenticate(Some("Bearer secret-tok-1"))
                .is_none()
        );
        assert!(
            api.auth()
                .authenticate(Some("Bearer secret-tok-2"))
                .is_some()
        );

        // Without API auth configured, GET + read_allowed is still enforced.
        let (st, _, _) = plugin_route(
            &server,
            None,
            &http::Method::GET,
            "devices/forget",
            None,
            None,
        )
        .await;
        assert_eq!(st, http::StatusCode::FORBIDDEN);
        let (st, _, _) = plugin_route(
            &server,
            None,
            &http::Method::POST,
            "insights/top",
            None,
            None,
        )
        .await;
        assert_eq!(st, http::StatusCode::METHOD_NOT_ALLOWED);

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&d);
    }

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

        pktinfo::send_with_pktinfo(&srv, b"pong", peer, info)
            .await
            .unwrap();

        let mut rbuf = [0u8; 64];
        let (rn, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..rn], b"pong");
        assert_eq!(from, target);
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

        let d = std::env::temp_dir().join(format!(
            "warren-tcp-pipe-{}-{}",
            std::process::id(),
            crate::api::auth::random_hex(4)
        ));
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

        let server = Server::start(Config::load(&cfg_path).unwrap(), Some(cfg_path))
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

    #[tokio::test(flavor = "multi_thread")]
    async fn sse_events_require_auth_and_stream_filtered_queries() {
        let d = std::env::temp_dir().join(format!(
            "warren-sse-test-{}-{}",
            std::process::id(),
            crate::api::auth::random_hex(4)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("tok"), "sse-secret-tok\n").unwrap();
        let cfg_path = d.join("warren.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200, "dnssec_check": {{ "enabled": false }} }},
  "cache": {{ "enabled": false }},
  "querylog": {{ "enabled": false }},
  "rewrites": [{{ "name": "allowed.test", "answer": ["192.0.2.9"] }}],
  "blocking": {{
    "groups": [{{ "name": "lan", "clients": ["127.0.0.1/32"], "block": ["blocked.test"] }}]
  }},
  "api": {{
    "tokens": [{{ "name": "reader", "secret": {{ "file": "tok" }} }}]
  }}
}}"#,
                d = d.display()
            ),
        )
        .unwrap();

        let server = Server::start(Config::load(&cfg_path).unwrap(), Some(cfg_path))
            .await
            .unwrap();
        let http_addr = server.http_addr.unwrap();
        let dns_addr = server.dns_addrs[0];

        // With no SSE client and querylog disabled, the hot-path log flag must be inactive.
        assert!(!server.resolver.plugin_hot_set().logs.is_active());

        // 1. Unauthenticated request is rejected with 401 before upgrading.
        let unauth = roundtrip(
            http_addr,
            &["GET /api/v1/events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"],
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401 "), "{unauth}");

        // 2. Authenticated SSE stream with ?client=127.0.0.1&blocked=1 upgrades cleanly.
        let mut sse = tokio::net::TcpStream::connect(http_addr).await.unwrap();
        sse.write_all(
            b"GET /api/v1/events?client=127.0.0.1&blocked=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer sse-secret-tok\r\nAccept: text/event-stream\r\n\r\n",
        )
        .await
        .unwrap();

        let mut received = String::new();
        let mut chunk = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !received.contains(": ping\n\n") && tokio::time::Instant::now() < deadline {
            let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "unexpected EOF waiting for SSE headers");
            received.push_str(&String::from_utf8_lossy(&chunk[..n]));
        }
        assert!(received.starts_with("HTTP/1.1 200 OK\r\n"), "{received}");
        assert!(
            received
                .to_ascii_lowercase()
                .contains("content-type: text/event-stream"),
            "{received}"
        );
        assert!(server.resolver.plugin_hot_set().logs.is_active());

        // 3. Send one allowed query (filtered out by blocked=1) and one blocked query.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut reply = [0u8; 512];
        client
            .send_to(&make_dns_query(1, "allowed.test."), dns_addr)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        client
            .send_to(&make_dns_query(2, "blocked.test."), dns_addr)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();

        // 4. Trigger reload status event as well.
        server.reload().await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !(received.contains("blocked.test") && received.contains("\"kind\":\"reload\""))
            && tokio::time::Instant::now() < deadline
        {
            let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "unexpected EOF waiting for SSE events");
            received.push_str(&String::from_utf8_lossy(&chunk[..n]));
        }
        assert!(received.contains("event: query"), "{received}");
        assert!(received.contains("blocked.test"), "{received}");
        assert!(!received.contains("allowed.test"), "{received}");
        assert!(received.contains("event: status"), "{received}");
        assert!(received.contains("\"kind\":\"reload\""), "{received}");

        drop(sse);
        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&d);
    }
}
