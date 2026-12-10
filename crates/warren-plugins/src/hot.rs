//! v0.2 plugins (`wit/v0.2`, package `warren:plugin@0.2.0`): hot hooks
//! (`request.filter`, `request.resolve`, `request.block`, `response.post`) plus `rules`.
//!
//! Hot path design:
//! - One [`InstancePre`] per plugin; a pool of `limits.instances` live, initialized
//!   instances (each with its own `Store`). A call checks out an idle instance, runs one
//!   export with an epoch deadline of `limits.hot_timeout_us`, and returns it. If every
//!   instance is busy, a temporary one is created (and dropped afterwards).
//! - An instance that traps (timeout, fuel, memory, panic) is discarded and replaced
//!   lazily: a trapped component instance must not be reused.
//! - [`Filters`] returned by `init` are compiled once; the host checks them before
//!   touching WebAssembly, so non-matching queries cost a few comparisons.
//! - A circuit breaker opens after `limits.breaker_failures` consecutive failures and
//!   skips the plugin (applying the `failure` policy) for `limits.breaker_secs`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wasmtime::component::{HasSelf, InstancePre, Linker, ResourceTable};

use wasmtime::{Store, StoreLimitsBuilder};
use wasmtime_wasi::sockets::SocketAddrUse;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpView};

use super::config::{FailurePolicy, PluginConfig};
use super::net::NetAllow;
use super::runtime::{
    AllowList, DEFAULT_BG_FUEL, MAX_WASM_TABLE_ELEMENTS, MAX_WASM_TABLES, PluginEnv, TICK, engine,
};
use warren_dns_data::rewrite::{RewriteRule, RewriteTarget, in_zone, normalize};

pub(crate) mod bindings {
    wasmtime::component::bindgen!({
        world: "host-full",
        path: "../../wit/v0.2",
        imports: {
            "warren:plugin/dns.resolve": async | trappable,
            "warren:plugin/net.resolve": async | trappable,
            "warren:plugin/tls.connect": async | trappable,
            "warren:plugin/tls.write": async | trappable,
            "warren:plugin/tls.read": async | trappable,
            "warren:plugin/host.call-plugin": async | trappable,
            default: trappable,
        },
        exports: { default: async },
    });
}

pub(crate) use bindings::exports::warren::plugin as ex;
use bindings::warren::plugin::{dns, host, kv, net, tls, types};

pub use host::NodeInfo;
pub use types::{DnsRecord, Query, Response};

/// Hook names (trace / metrics / `plugin info`).
pub use warren_config::plugins::{
    BLOCK, BLOCKLIST, CONTROL, EVENTS, FILTER, LOG, POST, RESOLVE, RULES,
};
/// Error prefix when a call-plugin target's background instance stayed busy.
pub const BUSY: &str = "busy";

/// Hooks a component exports (detected from the component's exports).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Exports {
    pub rules: bool,
    /// `view-rules` (additive): view-scoped rules; preferred over `rules` when both exist.
    pub view_rules: bool,
    pub filter: bool,
    pub resolve: bool,
    pub block: bool,
    pub post: bool,
    pub log: bool,
    /// `query-log-ext` (additive): tagged events; preferred over `query-log` when both exist.
    pub log_ext: bool,
    pub blocklist: bool,
    pub events: bool,
    pub control: bool,
}

impl Exports {
    pub fn hot(&self) -> bool {
        self.filter || self.resolve || self.block || self.post
    }
    pub fn names(&self) -> Vec<&'static str> {
        [
            (self.rules || self.view_rules, RULES),
            (self.filter, FILTER),
            (self.resolve, RESOLVE),
            (self.block, BLOCK),
            (self.post, POST),
            (self.log || self.log_ext, LOG),
            (self.blocklist, BLOCKLIST),
            (self.events, EVENTS),
            (self.control, CONTROL),
        ]
        .into_iter()
        .filter_map(|(b, n)| b.then_some(n))
        .collect()
    }
}

/// Host-side view of the server used by `dns.resolve` / `node()` imports.
pub trait HostServices: Send + Sync {
    /// Resolve through the pipeline with plugins disabled (recursion guard).
    fn resolve(
        &self,
        name: String,
        qtype: u16,
    ) -> futures::future::BoxFuture<'static, Result<Vec<DnsRecord>, String>>;
    fn node(&self) -> host::NodeInfo;
}

/// Max size of `host.call-plugin` params and result.
pub const XCALL_MAX_BYTES: usize = 1 << 20;

/// Host-side dispatcher for `host.call-plugin` (implemented by the plugin manager over a
/// snapshot of running plugins).
pub trait PluginCaller: Send + Sync {
    /// Call `target`'s `control.call(method, params)` as a nested (non-reentrant) call.
    fn call(
        &self,
        target: String,
        method: String,
        params: String,
    ) -> futures::future::BoxFuture<'static, Result<String, XCallError>>;
}

/// Why a `host.call-plugin` failed (also the `result` label of `warren_plugin_xcalls_total`).
#[derive(Debug)]
pub enum XCallError {
    NotRunning(String),
    Busy(String),
    Failed(String),
}

impl XCallError {
    fn label(&self) -> &'static str {
        match self {
            XCallError::NotRunning(_) => "not_running",
            XCallError::Busy(_) => "busy",
            XCallError::Failed(_) => "error",
        }
    }
    fn message(self) -> String {
        match self {
            XCallError::NotRunning(m) | XCallError::Busy(m) | XCallError::Failed(m) => m,
        }
    }
}

/// Store state for v0.2 instances.
pub(crate) struct State2 {
    wasi: WasiCtx,
    http: WasiHttpCtx,
    table: ResourceTable,
    hooks: AllowList,
    limits: wasmtime::StoreLimits,
    env: Arc<PluginEnv>,
    services: Option<Arc<dyn HostServices>>,
    dns_allowed: bool,
    /// `capabilities.allow_net` (socket check + `net.resolve`); `None` in the manifest probe.
    net: Option<Arc<NetAllow>>,
    /// `host.call-plugin` dispatcher and allowlist.
    caller: Option<Arc<dyn PluginCaller>>,
    call_plugins: Arc<std::collections::BTreeMap<String, Vec<String>>>,
    /// Set for the duration of a background hook call (rules, log, events, control,
    /// blocklist); hot hooks and init run with `bg = false`.
    bg: bool,
    /// The current call is itself a `host.call-plugin` target (no further calls).
    nested: bool,
    /// Open host-managed TLS TCP client streams for `warren:plugin/tls@0.2.0`.
    /// Bounded per store and automatically closed when the store drops.
    tls_conns: HashMap<u32, tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    next_tls_id: u32,
}

impl WasiView for State2 {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for State2 {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.hooks,
        }
    }
}

impl types::Host for State2 {}

impl host::Host for State2 {
    fn log(&mut self, level: host::Level, msg: String) -> wasmtime::Result<()> {
        let p = &self.env.name;
        let msg: String = msg.chars().take(4096).collect();
        match level {
            host::Level::Trace => tracing::trace!(target: "warren::plugin", plugin = %p, "{msg}"),
            host::Level::Debug => tracing::debug!(target: "warren::plugin", plugin = %p, "{msg}"),
            host::Level::Info => tracing::info!(target: "warren::plugin", plugin = %p, "{msg}"),
            host::Level::Warn => tracing::warn!(target: "warren::plugin", plugin = %p, "{msg}"),
            host::Level::Error => tracing::error!(target: "warren::plugin", plugin = %p, "{msg}"),
        }
        Ok(())
    }
    fn counter(
        &mut self,
        name: String,
        labels: Vec<(String, String)>,
        n: u64,
    ) -> wasmtime::Result<()> {
        super::runtime::record_counter(&self.env.name, &name, &labels, n);
        Ok(())
    }
    fn gauge(
        &mut self,
        name: String,
        labels: Vec<(String, String)>,
        value: f64,
    ) -> wasmtime::Result<()> {
        super::runtime::record_gauge(&self.env.name, &name, &labels, value);
        Ok(())
    }
    fn secret(&mut self, name: String) -> wasmtime::Result<Option<String>> {
        Ok(self.env.secret(&name))
    }
    fn alert(
        &mut self,
        title: String,
        body: String,
        priority: host::Priority,
    ) -> wasmtime::Result<()> {
        let prio = match priority {
            host::Priority::Low => warren_observability::alerts::Priority::Low,
            host::Priority::Default => warren_observability::alerts::Priority::Default,
            host::Priority::High => warren_observability::alerts::Priority::High,
            host::Priority::Urgent => warren_observability::alerts::Priority::Urgent,
        };
        let title: String = title.chars().take(200).collect();
        let body: String = body.chars().take(4000).collect();
        tracing::info!(target: "warren::plugin", plugin = %self.env.name, "alert: {title}");
        warren_observability::alerts::fire(
            format!("plugin:{}:{title}", self.env.name),
            format!("[{}] {title}", self.env.name),
            body,
            prio,
        );
        Ok(())
    }
    async fn call_plugin(
        &mut self,
        name: String,
        method: String,
        params: String,
    ) -> wasmtime::Result<Result<String, String>> {
        let from = self.env.name.clone();
        let deny = |label: &str, msg: String| {
            warren_observability::metrics::global().plugin_xcall(&from, &name, label);
            Ok(Err(msg))
        };
        if !self.bg {
            return deny("hot", "call-plugin is only available in background hooks (rules, query-log, events, control, blocklist-source)".into());
        }
        if self.nested {
            return deny(
                "nested",
                format!(
                    "call-plugin is not available inside a call from another plugin (depth 1); {from} was called by another plugin"
                ),
            );
        }
        let allowed = self
            .call_plugins
            .get(&name)
            .is_some_and(|m| m.iter().any(|x| x == "*" || *x == method));
        if !allowed {
            return deny(
                "denied",
                format!("call-plugin {name}.{method} not allowed (capabilities.call_plugins)"),
            );
        }
        if params.len() > XCALL_MAX_BYTES {
            return deny(
                "too_large",
                format!("call-plugin params exceed {XCALL_MAX_BYTES} bytes"),
            );
        }
        let Some(caller) = self.caller.clone() else {
            return deny("not_running", "call-plugin unavailable".into());
        };
        let r = caller.call(name.clone(), method, params).await;
        let r = match r {
            Ok(v) if v.len() > XCALL_MAX_BYTES => Err(XCallError::Failed(format!(
                "call-plugin result from {name} exceeds {XCALL_MAX_BYTES} bytes"
            ))),
            r => r,
        };
        match r {
            Ok(v) => {
                warren_observability::metrics::global().plugin_xcall(&from, &name, "ok");
                Ok(Ok(v))
            }
            Err(e) => {
                warren_observability::metrics::global().plugin_xcall(&from, &name, e.label());
                Ok(Err(e.message()))
            }
        }
    }
    fn node(&mut self) -> wasmtime::Result<host::NodeInfo> {
        Ok(match &self.services {
            Some(s) => s.node(),
            None => host::NodeInfo {
                name: node_name(),
                vrrp_state: None,
                config_hash: String::new(),
            },
        })
    }
}

pub fn node_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

impl kv::Host for State2 {
    fn get(&mut self, key: String) -> wasmtime::Result<Option<String>> {
        Ok(self.env.kv_get(&key))
    }
    fn set(&mut self, key: String, value: String) -> wasmtime::Result<Result<(), String>> {
        Ok(self.env.kv_update(|m| {
            m.insert(key, value);
        }))
    }
    fn delete(&mut self, key: String) -> wasmtime::Result<Result<(), String>> {
        Ok(self.env.kv_update(|m| {
            m.remove(&key);
        }))
    }
    fn keys(&mut self, prefix: String) -> wasmtime::Result<Vec<String>> {
        Ok(self.env.kv_keys(&prefix))
    }
}

impl dns::Host for State2 {
    async fn resolve(
        &mut self,
        name: String,
        qtype: u16,
    ) -> wasmtime::Result<Result<Vec<DnsRecord>, String>> {
        if !self.dns_allowed {
            return Ok(Err("dns_resolve capability not enabled".into()));
        }
        let Some(s) = self.services.clone() else {
            return Ok(Err("dns.resolve unavailable".into()));
        };
        Ok(s.resolve(name, qtype).await)
    }
}

impl net::Host for State2 {
    async fn resolve(
        &mut self,
        host: String,
        port: u16,
    ) -> wasmtime::Result<Result<Vec<String>, String>> {
        // Never on the DNS request path: hot hooks and init run with bg = false.
        if !self.bg {
            return Ok(Err("net.resolve is only available in background hooks (rules, query-log, events, control, blocklist-source)".into()));
        }
        let Some(n) = self.net.clone() else {
            return Ok(Err("net.resolve unavailable".into()));
        };
        Ok(n.resolve(&host, port)
            .await
            .map(|v| v.iter().map(|a| a.to_string()).collect()))
    }
}

/// Per-store limit on concurrent `warren:plugin/tls` sockets.
const TLS_MAX_CONNS: usize = 16;
/// Bounded timeout for TCP connect + optional PG SSLRequest + TLS handshake.
const TLS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded timeout for a single `tls.read` / `tls.write` call.
const TLS_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum bytes per `tls.read` or `tls.write` call.
const TLS_MAX_CHUNK: usize = 1024 * 1024;
/// PostgreSQL 8-byte SSLRequest startup packet (length = 8, code = 80877103).
const PG_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// WebPKI CA chain verifier without hostname checking (PostgreSQL `sslmode=verify-ca`).
#[derive(Debug)]
struct CaOnlyVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for CaOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let map = |e: webpki::Error| {
            rustls::Error::General(format!("certificate CA verification failed: {e}"))
        };
        let cert = webpki::EndEntityCert::try_from(end_entity).map_err(map)?;
        cert.verify_for_usage(
            self.provider.signature_verification_algorithms.all,
            webpki_roots::TLS_SERVER_ROOTS,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(map)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn parse_server_name(s: &str) -> Result<ServerName<'static>, String> {
    let clean = s
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if clean.is_empty() {
        return Err(format!("invalid tls server name {s:?}"));
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(ServerName::from(ip));
    }
    ServerName::try_from(clean.to_string())
        .map_err(|e| format!("invalid tls server name {s:?}: {e}"))
}

fn build_tls_client_config(
    verify: &str,
    cap_mode: Option<super::tls_pin::TlsMode>,
) -> rustls::ClientConfig {
    use super::tls_pin::TlsMode;
    match cap_mode {
        Some(TlsMode::Pin(pin)) => super::tls_pin::client_config(TlsMode::Pin(pin)),
        Some(TlsMode::Insecure) => super::tls_pin::client_config(TlsMode::Insecure),
        None => match verify {
            "none" => super::tls_pin::client_config(TlsMode::Insecure),
            "ca" => {
                // ring is kept for static musl cross-compilation
                #[allow(deprecated)]
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                rustls::ClientConfig::builder_with_provider(provider.clone())
                    .with_safe_default_protocol_versions()
                    .expect("ring supports default versions")
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(CaOnlyVerifier { provider }))
                    .with_no_client_auth()
            }
            _ => {
                // ring is kept for static musl cross-compilation
                #[allow(deprecated)]
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let roots = rustls::RootCertStore {
                    roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
                };
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .expect("ring supports default versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth()
            }
        },
    }
}

async fn connect_tls_stream(
    addrs: &[SocketAddr],
    server_name: ServerName<'static>,
    tls_cfg: rustls::ClientConfig,
    pg_ssl_request: bool,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    let connect = async {
        let mut last_err = String::new();
        let mut tcp = None;
        for &addr in addrs {
            match tokio::net::TcpStream::connect(addr).await {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(e) => last_err = format!("connect {addr}: {e}"),
            }
        }
        let mut tcp = tcp.ok_or(last_err)?;
        let _ = tcp.set_nodelay(true);
        if pg_ssl_request {
            tcp.write_all(&PG_SSL_REQUEST)
                .await
                .map_err(|e| format!("pg SSLRequest write: {e}"))?;
            tcp.flush()
                .await
                .map_err(|e| format!("pg SSLRequest flush: {e}"))?;
            let mut reply = [0u8; 1];
            tcp.read_exact(&mut reply)
                .await
                .map_err(|e| format!("pg SSLRequest read: {e}"))?;
            match reply[0] {
                b'S' => {}
                b'N' => return Err("server_no_ssl".into()),
                other => {
                    return Err(format!(
                        "unexpected PostgreSQL SSLRequest reply: 0x{other:02x}"
                    ));
                }
            }
        }
        tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("tls handshake: {e}"))
    };
    tokio::time::timeout(TLS_CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| {
            format!(
                "tls connect timed out after {}s",
                TLS_CONNECT_TIMEOUT.as_secs()
            )
        })?
}

impl State2 {
    fn alloc_tls_id(&mut self) -> u32 {
        loop {
            self.next_tls_id = self.next_tls_id.wrapping_add(1);
            if self.next_tls_id != 0 && !self.tls_conns.contains_key(&self.next_tls_id) {
                return self.next_tls_id;
            }
        }
    }
}

impl tls::Host for State2 {
    async fn connect(
        &mut self,
        host: String,
        port: u16,
        sni: Option<String>,
        verify: String,
        pg_ssl_request: bool,
    ) -> wasmtime::Result<Result<u32, String>> {
        if !self.bg {
            return Ok(Err("tls.connect is only available in background hooks (rules, query-log, events, control, blocklist-source)".into()));
        }
        if self.tls_conns.len() >= TLS_MAX_CONNS {
            return Ok(Err(format!(
                "too many open tls connections (max {TLS_MAX_CONNS})"
            )));
        }
        if !matches!(verify.as_str(), "full" | "ca" | "none") {
            return Ok(Err(format!(
                "invalid tls verify mode {verify:?} (expected \"full\", \"ca\", or \"none\")"
            )));
        }
        let Some(net) = self.net.clone() else {
            return Ok(Err("tls.connect unavailable".into()));
        };
        let addrs = match net.resolve(&host, port).await {
            Ok(a) if !a.is_empty() => a,
            Ok(_) => return Ok(Err(format!("{host}:{port}: no addresses"))),
            Err(e) => return Ok(Err(e)),
        };
        let sni_raw = sni.as_deref().filter(|s| !s.is_empty()).unwrap_or(&host);
        let server_name = match parse_server_name(sni_raw) {
            Ok(n) => n,
            Err(e) => return Ok(Err(e)),
        };
        let tls_cfg = build_tls_client_config(&verify, self.hooks.tls_mode_for(&host, port));
        let stream = match connect_tls_stream(&addrs, server_name, tls_cfg, pg_ssl_request).await {
            Ok(s) => s,
            Err(e) => return Ok(Err(e)),
        };
        let id = self.alloc_tls_id();
        self.tls_conns.insert(id, stream);
        Ok(Ok(id))
    }

    async fn write(&mut self, handle: u32, data: Vec<u8>) -> wasmtime::Result<Result<(), String>> {
        if !self.bg {
            return Ok(Err("tls.write is only available in background hooks (rules, query-log, events, control, blocklist-source)".into()));
        }
        if data.len() > TLS_MAX_CHUNK {
            return Ok(Err(format!(
                "tls.write exceeds max chunk size ({TLS_MAX_CHUNK} bytes)"
            )));
        }
        let Some(stream) = self.tls_conns.get_mut(&handle) else {
            return Ok(Err(format!("unknown tls handle {handle}")));
        };
        let fut = async {
            stream.write_all(&data).await?;
            stream.flush().await
        };
        match tokio::time::timeout(TLS_IO_TIMEOUT, fut).await {
            Ok(Ok(())) => Ok(Ok(())),
            Ok(Err(e)) => Ok(Err(format!("tls write: {e}"))),
            Err(_) => Ok(Err("tls write timed out".into())),
        }
    }

    async fn read(
        &mut self,
        handle: u32,
        max_bytes: u32,
    ) -> wasmtime::Result<Result<Vec<u8>, String>> {
        if !self.bg {
            return Ok(Err("tls.read is only available in background hooks (rules, query-log, events, control, blocklist-source)".into()));
        }
        let Some(stream) = self.tls_conns.get_mut(&handle) else {
            return Ok(Err(format!("unknown tls handle {handle}")));
        };
        let cap = (max_bytes as usize).min(TLS_MAX_CHUNK);
        if cap == 0 {
            return Ok(Ok(vec![]));
        }
        let mut buf = vec![0u8; cap];
        match tokio::time::timeout(TLS_IO_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(n)) => {
                buf.truncate(n);
                Ok(Ok(buf))
            }
            Ok(Err(e)) => Ok(Err(format!("tls read: {e}"))),
            Err(_) => Ok(Err("tls read timed out".into())),
        }
    }

    fn close(&mut self, handle: u32) -> wasmtime::Result<()> {
        self.tls_conns.remove(&handle);
        Ok(())
    }
}

fn linker() -> Result<Linker<State2>> {
    let mut l = Linker::new(engine());
    wasmtime_wasi::p2::add_to_linker_async(&mut l)?;
    wasmtime_wasi_http::p2::add_only_http_to_linker_async(&mut l)?;
    bindings::HostFull::add_to_linker::<_, HasSelf<State2>>(&mut l, |s| s)?;
    Ok(l)
}

/// Compiled filters. A query is eligible when every non-empty field matches.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Filters {
    pub zones: Vec<String>,
    pub qtypes: Vec<u16>,
    pub clients: Vec<IpNet>,
    pub groups: Vec<String>,
}

impl Filters {
    fn from_wit(f: types::Filters) -> Result<Self> {
        Ok(Self {
            zones: f.zones.iter().map(|z| normalize(z)).collect(),
            qtypes: f.qtypes,
            clients: f
                .clients
                .iter()
                .map(|c| {
                    c.parse::<IpNet>()
                        .or_else(|_| c.parse::<IpAddr>().map(IpNet::from))
                        .with_context(|| format!("filter client {c:?}"))
                })
                .collect::<Result<_>>()?,
            groups: f.groups,
        })
    }

    #[inline]
    pub fn matches(&self, name: &str, qtype: u16, client: IpAddr, group: Option<&str>) -> bool {
        (self.qtypes.is_empty() || self.qtypes.contains(&qtype))
            && (self.zones.is_empty()
                || self.zones.iter().any(|z| z.is_empty() || in_zone(name, z)))
            && (self.clients.is_empty() || self.clients.iter().any(|n| n.contains(&client)))
            && (self.groups.is_empty() || group.is_some_and(|g| self.groups.iter().any(|x| x == g)))
    }
}

/// Export indices resolved once per component (cheap per-instance `load`).
struct Indices {
    lifecycle: ex::lifecycle::GuestIndices,
    rules: Option<ex::rules::GuestIndices>,
    view_rules: Option<ex::view_rules::GuestIndices>,
    filter: Option<ex::request_filter::GuestIndices>,
    resolve: Option<ex::request_resolve::GuestIndices>,
    block: Option<ex::request_block::GuestIndices>,
    post: Option<ex::response_post::GuestIndices>,
    log: Option<ex::query_log::GuestIndices>,
    log_ext: Option<ex::query_log_ext::GuestIndices>,
    blocklist: Option<ex::blocklist_source::GuestIndices>,
    events: Option<ex::events::GuestIndices>,
    control: Option<ex::control::GuestIndices>,
}

/// Bound exports of one instance.
pub(crate) struct Guests {
    lifecycle: ex::lifecycle::Guest,
    rules: Option<ex::rules::Guest>,
    view_rules: Option<ex::view_rules::Guest>,
    filter: Option<ex::request_filter::Guest>,
    resolve: Option<ex::request_resolve::Guest>,
    block: Option<ex::request_block::Guest>,
    post: Option<ex::response_post::Guest>,
    log: Option<ex::query_log::Guest>,
    log_ext: Option<ex::query_log_ext::Guest>,
    blocklist: Option<ex::blocklist_source::Guest>,
    events: Option<ex::events::Guest>,
    control: Option<ex::control::Guest>,
}

/// One live, initialized instance.
struct Live {
    store: Store<State2>,
    g: Guests,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct BreakerStatus {
    pub open: bool,
    pub consecutive_failures: u32,
    pub open_until_unix: Option<u64>,
    pub trips: u64,
}

/// A loaded v0.2 plugin.
pub struct HotPlugin {
    pub cfg: PluginConfig,
    pub sha256: String,
    pub schema: serde_json::Value,
    pub exports: Exports,
    pub filters: Filters,
    pre: InstancePre<State2>,
    idx: Indices,
    env: Arc<PluginEnv>,
    allow_http: AllowList,
    allow_net: Arc<NetAllow>,
    services: Option<Arc<dyn HostServices>>,
    caller: Option<Arc<dyn PluginCaller>>,
    call_plugins: Arc<std::collections::BTreeMap<String, Vec<String>>>,
    idle: Mutex<Vec<Live>>,
    /// Bounds total concurrent hot WASM instances (`limits.instances * 2`) so a query burst
    /// cannot spawn unbounded instances and OOM the host.
    hot_slots: tokio::sync::Semaphore,
    /// Instance for background hooks (log, events, control), created on first use and
    /// discarded after a trap. Calls are serialized because stateful plugins (`insights`,
    /// `devices`, `pg-querylog`) share in-memory WASM state between `query-log` and `control`.
    bg: tokio::sync::Mutex<Option<Live>>,
    // Breaker: consecutive failures per hook (a healthy hook must not mask a failing one);
    // any hook reaching the threshold opens the breaker for the whole plugin.
    failures: [AtomicU32; 4],
    open_until_ms: AtomicU64,
    trips: AtomicU64,
    epoch0: Instant,
}

/// Outcome of a hot call from the pipeline's point of view.
pub enum Hot<T> {
    /// Filters did not match: WebAssembly was not entered.
    Skipped,
    Ok(T),
    /// Failed (error/timeout/trap) or breaker open; `fail_closed` -> SERVFAIL.
    Failed {
        error: String,
        policy: FailurePolicy,
    },
}

impl HotPlugin {
    pub fn name(&self) -> &str {
        &self.cfg.name
    }

    fn new_store(&self, timeout_ticks: u64) -> Result<Store<State2>> {
        let mut wasi = wasmtime_wasi::WasiCtxBuilder::new();
        wasi.allow_ip_name_lookup(false);
        if self.allow_net.is_empty() {
            wasi.allow_tcp(false).allow_udp(false);
        } else {
            let allow = self.allow_net.clone();
            let name = self.cfg.name.clone();
            wasi.allow_tcp(true).allow_udp(true).socket_addr_check(move |addr, use_| {
                let ok = match use_ {
                    // Binding to an ephemeral local address is needed for connect/send.
                    SocketAddrUse::TcpBind | SocketAddrUse::UdpBind => addr.ip().is_unspecified() && addr.port() == 0,
                    SocketAddrUse::TcpListen | SocketAddrUse::TcpAccept => false,
                    SocketAddrUse::TcpConnect | SocketAddrUse::UdpSend | SocketAddrUse::UdpReceive => allow.allows(&addr),
                };
                if !ok {
                    tracing::warn!(target: "warren::plugin", plugin = %name, %addr, ?use_, "plugin socket denied (not in allow_net)");
                }
                Box::pin(async move { ok })
            });
        }
        let state = State2 {
            wasi: wasi.build(),
            http: WasiHttpCtx::new(),
            table: ResourceTable::new(),
            hooks: self.allow_http.fresh(),
            limits: StoreLimitsBuilder::new()
                .memory_size((self.cfg.limits.memory_mb as usize) << 20)
                .instances(64)
                .tables(MAX_WASM_TABLES)
                .table_elements(MAX_WASM_TABLE_ELEMENTS)
                .trap_on_grow_failure(true)
                .build(),
            env: self.env.clone(),
            services: self.services.clone(),
            dns_allowed: self.cfg.capabilities.dns_resolve,
            net: Some(self.allow_net.clone()),
            caller: self.caller.clone(),
            call_plugins: self.call_plugins.clone(),
            bg: false,
            nested: false,
            tls_conns: HashMap::new(),
            next_tls_id: 0,
        };
        let mut store = Store::new(engine(), state);
        store.limiter(|s| &mut s.limits);
        store.set_fuel(self.cfg.limits.fuel.unwrap_or(DEFAULT_BG_FUEL))?;
        store.set_epoch_deadline(timeout_ticks.max(1));
        store.epoch_deadline_trap();
        Ok(store)
    }

    fn bg_ticks(&self) -> u64 {
        self.cfg
            .limits
            .bg_timeout_ms
            .div_ceil(TICK.as_millis() as u64)
            .max(1)
    }

    /// Wall-clock limit of a background-instance hook: `control_timeout_ms` for `control`.
    fn hook_timeout_ms(&self, hook: &str) -> u64 {
        match hook {
            CONTROL => self
                .cfg
                .limits
                .control_timeout_ms
                .unwrap_or(self.cfg.limits.bg_timeout_ms),
            _ => self.cfg.limits.bg_timeout_ms,
        }
    }

    fn hot_ticks(&self) -> u64 {
        // +1: the current tick may be about to end.
        self.cfg
            .limits
            .hot_timeout_us
            .div_ceil(TICK.as_micros() as u64)
            .max(1)
            + 1
    }

    async fn instantiate(&self, store: &mut Store<State2>) -> wasmtime::Result<Guests> {
        let inst = self.pre.instantiate_async(&mut *store).await?;
        let i = &self.idx;
        Ok(Guests {
            lifecycle: i.lifecycle.load(&mut *store, &inst)?,
            rules: i
                .rules
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
            view_rules: i
                .view_rules
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
            filter: i
                .filter
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
            resolve: i
                .resolve
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
            block: i
                .block
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
            post: i
                .post
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
            log: i
                .log
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
            log_ext: i
                .log_ext
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
            blocklist: i
                .blocklist
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
            events: i
                .events
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
            control: i
                .control
                .as_ref()
                .map(|x| x.load(&mut *store, &inst))
                .transpose()?,
        })
    }

    /// Instantiate + `init` (bounded by `bg_timeout_ms`).
    async fn spawn_live(&self) -> Result<(Live, types::Filters)> {
        let mut store = self.new_store(self.bg_ticks())?;
        let cfg = serde_json::to_string(&self.cfg.config)?;
        let fut = async {
            let g = self.instantiate(&mut store).await?;
            let f = g.lifecycle.call_init(&mut store, &cfg).await?;
            wasmtime::Result::Ok((g, f))
        };
        let (g, f) =
            match tokio::time::timeout(Duration::from_millis(self.cfg.limits.bg_timeout_ms), fut)
                .await
            {
                Ok(r) => r.map_err(|e| explain_trap(e, &self.cfg))?,
                Err(_) => bail!("init timed out after {} ms", self.cfg.limits.bg_timeout_ms),
            };
        let filters = f.map_err(|e| anyhow!("init failed: {e}"))?;
        Ok((Live { store, g }, filters))
    }

    fn now_ms(&self) -> u64 {
        self.epoch0.elapsed().as_millis() as u64
    }

    pub fn breaker(&self) -> BreakerStatus {
        let until = self.open_until_ms.load(Ordering::Relaxed);
        let now = self.now_ms();
        let open = until > now;
        BreakerStatus {
            open,
            consecutive_failures: self
                .failures
                .iter()
                .map(|f| f.load(Ordering::Relaxed))
                .max()
                .unwrap_or(0),
            open_until_unix: open
                .then(|| warren_dns_data::provider_state::now() + (until - now).div_ceil(1000)),
            trips: self.trips.load(Ordering::Relaxed),
        }
    }

    fn record(&self, hook: &str, ok: bool, err: Option<&str>) {
        let slot = &self.failures[match hook {
            FILTER => 0,
            RESOLVE => 1,
            BLOCK => 2,
            _ => 3,
        }];
        if ok {
            slot.store(0, Ordering::Relaxed);
            return;
        }
        let n = slot.fetch_add(1, Ordering::Relaxed) + 1;
        if n >= self.cfg.limits.breaker_failures {
            let now = self.now_ms();
            let cur = self.open_until_ms.load(Ordering::Acquire);
            let until = now.saturating_add(self.cfg.limits.breaker_secs.saturating_mul(1000));
            if cur <= now
                && self
                    .open_until_ms
                    .compare_exchange(cur, until, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                for f in &self.failures {
                    f.store(0, Ordering::Relaxed);
                }
                self.trips.fetch_add(1, Ordering::Relaxed);
                let name = &self.cfg.name;
                tracing::error!(target: "warren::plugin", plugin = %name, hook, "circuit breaker open for {}s after {n} failures: {}", self.cfg.limits.breaker_secs, err.unwrap_or(""));
                warren_observability::metrics::global().plugin_breaker_trip(name);
                warren_observability::events::emit(
                    warren_observability::events::EventKind::PluginBreakerOpen,
                    name.clone(),
                    format!("{hook}: {n} failures: {}", err.unwrap_or("")),
                );
                warren_observability::alerts::fire(
                    format!("plugin-breaker:{name}"),
                    format!("Plugin {name} disabled"),
                    format!(
                        "{n} consecutive {hook} failures, skipping for {}s ({:?}): {}",
                        self.cfg.limits.breaker_secs,
                        self.cfg.failure,
                        err.unwrap_or("")
                    ),
                    warren_observability::alerts::Priority::High,
                );
            }
        }
    }

    fn max_hot_instances(&self) -> usize {
        self.cfg.limits.instances.max(1).saturating_mul(2)
    }

    /// Run `f` on a pooled instance with the hot deadline. Never panics; returns
    /// `Failed` on any error so the pipeline can apply the policy.
    async fn hot_call<'q, T: Send>(
        &self,
        hook: &'static str,
        name: &str,
        qtype: u16,
        client: IpAddr,
        group: Option<&str>,
        f: impl for<'a> FnOnce(
            &'a Guests,
            &'a mut Store<State2>,
            std::marker::PhantomData<&'a &'q ()>,
        ) -> futures::future::BoxFuture<'a, wasmtime::Result<T>>
        + Send
        + 'q,
    ) -> Hot<T> {
        if !self.filters.matches(name, qtype, client, group) {
            warren_observability::metrics::global().plugin_skip(&self.cfg.name, hook);
            return Hot::Skipped;
        }
        let policy = self.cfg.failure;
        if self.open_until_ms.load(Ordering::Acquire) > self.now_ms() {
            warren_observability::metrics::global().plugin_hot(
                &self.cfg.name,
                hook,
                "breaker_open",
                Duration::ZERO,
            );
            return Hot::Failed {
                error: "circuit breaker open".into(),
                policy,
            };
        }
        let t0 = Instant::now();
        let hot_timeout = Duration::from_micros(self.cfg.limits.hot_timeout_us);
        let _permit = match tokio::time::timeout(hot_timeout, self.hot_slots.acquire()).await {
            Ok(Ok(p)) => p,
            _ => {
                let msg = format!(
                    "hot instance pool saturated ({} max concurrent) for {} us",
                    self.max_hot_instances(),
                    self.cfg.limits.hot_timeout_us
                );
                self.record(hook, false, Some(&msg));
                warren_observability::metrics::global().plugin_hot(
                    &self.cfg.name,
                    hook,
                    "timeout",
                    t0.elapsed(),
                );
                return Hot::Failed { error: msg, policy };
            }
        };
        let pooled = self.idle.lock().unwrap().pop();
        let mut live = match pooled {
            Some(l) => l,
            None => match self.spawn_live().await {
                Ok((l, _)) => l,
                Err(e) => {
                    let msg = format!("{e:#}");
                    self.record(hook, false, Some(&msg));
                    warren_observability::metrics::global().plugin_hot(
                        &self.cfg.name,
                        hook,
                        "error",
                        t0.elapsed(),
                    );
                    return Hot::Failed { error: msg, policy };
                }
            },
        };
        live.store.set_epoch_deadline(self.hot_ticks());
        let _ = live
            .store
            .set_fuel(self.cfg.limits.fuel.unwrap_or(DEFAULT_BG_FUEL));
        // The tokio timeout covers awaited host I/O (dns.resolve); the epoch covers CPU.
        let r = {
            let Live { store, g } = &mut live;
            tokio::time::timeout(
                hot_timeout + TICK * 2,
                f(g, store, std::marker::PhantomData),
            )
            .await
        };
        let elapsed = t0.elapsed();
        match r {
            Ok(Ok(v)) => {
                self.record(hook, true, None);
                warren_observability::metrics::global().plugin_hot(
                    &self.cfg.name,
                    hook,
                    "ok",
                    elapsed,
                );
                let mut idle = self.idle.lock().unwrap();
                if idle.len() < self.cfg.limits.instances {
                    idle.push(live);
                }
                Hot::Ok(v)
            }
            Ok(Err(e)) => {
                // Trapped instance is dropped (not returned to the pool).
                let result = trap_kind(&e);
                let msg = format!("{:#}", explain_trap_hot(e, &self.cfg));
                self.record(hook, false, Some(&msg));
                warren_observability::metrics::global().plugin_hot(
                    &self.cfg.name,
                    hook,
                    result,
                    elapsed,
                );
                Hot::Failed { error: msg, policy }
            }
            Err(_) => {
                let msg = format!("timed out after {} us", self.cfg.limits.hot_timeout_us);
                self.record(hook, false, Some(&msg));
                warren_observability::metrics::global().plugin_hot(
                    &self.cfg.name,
                    hook,
                    "timeout",
                    elapsed,
                );
                Hot::Failed { error: msg, policy }
            }
        }
    }

    pub async fn filter(&self, q: &Query) -> Hot<ex::request_filter::FilterAction> {
        if !self.exports.filter {
            return Hot::Skipped;
        }
        let client = q.client.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        self.hot_call(
            FILTER,
            &q.name,
            q.qtype,
            client,
            q.group.as_deref(),
            |g, s, _| {
                Box::pin(async move {
                    g.filter
                        .as_ref()
                        .expect("export checked")
                        .call_filter(s, q)
                        .await
                })
            },
        )
        .await
    }

    pub async fn resolve(&self, q: &Query) -> Hot<ex::request_resolve::ResolveAction> {
        if !self.exports.resolve {
            return Hot::Skipped;
        }
        let client = q.client.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        self.hot_call(
            RESOLVE,
            &q.name,
            q.qtype,
            client,
            q.group.as_deref(),
            |g, s, _| {
                Box::pin(async move {
                    g.resolve
                        .as_ref()
                        .expect("export checked")
                        .call_resolve(s, q)
                        .await
                })
            },
        )
        .await
    }

    pub async fn block(&self, q: &Query) -> Hot<ex::request_block::BlockAction> {
        if !self.exports.block {
            return Hot::Skipped;
        }
        let client = q.client.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        self.hot_call(
            BLOCK,
            &q.name,
            q.qtype,
            client,
            q.group.as_deref(),
            |g, s, _| {
                Box::pin(async move {
                    g.block
                        .as_ref()
                        .expect("export checked")
                        .call_block(s, q)
                        .await
                })
            },
        )
        .await
    }

    pub async fn post(&self, q: &Query, r: &Response) -> Hot<Option<Response>> {
        if !self.exports.post {
            return Hot::Skipped;
        }
        let client = q.client.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        self.hot_call(
            POST,
            &q.name,
            q.qtype,
            client,
            q.group.as_deref(),
            |g, s, _| {
                Box::pin(async move {
                    g.post
                        .as_ref()
                        .expect("export checked")
                        .call_post(s, q, r)
                        .await
                })
            },
        )
        .await
    }

    /// Run a background hook on the shared bg instance (bounded by `bg_timeout_ms`).
    /// Returns the guest result along with any `allow_http` denials captured during the call.
    async fn bg_call<'q, T: Send>(
        &self,
        hook: &'static str,
        xcall: bool,
        f: impl for<'a> FnOnce(
            &'a Guests,
            &'a mut Store<State2>,
            std::marker::PhantomData<&'a &'q ()>,
        ) -> futures::future::BoxFuture<'a, wasmtime::Result<T>>
        + Send
        + 'q,
    ) -> Result<(T, Vec<String>)> {
        let t0 = Instant::now();
        let limit_ms = self.hook_timeout_ms(hook);
        let mut slot = if xcall {
            // Bounded wait: two plugins calling each other from busy bg hooks must not deadlock.
            match tokio::time::timeout(
                Duration::from_millis(self.cfg.limits.bg_timeout_ms),
                self.bg.lock(),
            )
            .await
            {
                Ok(g) => g,
                Err(_) => {
                    warren_observability::metrics::global().plugin_call(
                        &self.cfg.name,
                        hook,
                        "busy",
                        t0.elapsed(),
                    );
                    return Err(anyhow!(
                        "{BUSY}: plugin {} background instance busy for {} ms",
                        self.cfg.name,
                        self.cfg.limits.bg_timeout_ms
                    ));
                }
            }
        } else {
            self.bg.lock().await
        };
        if slot.is_none() {
            *slot = Some(self.spawn_live().await?.0);
        }
        let live = slot.as_mut().expect("bg instance");
        live.store.data().hooks.denied.lock().unwrap().clear();
        let denied_arc = live.store.data().hooks.denied.clone();
        live.store.data_mut().bg = true;
        live.store.data_mut().nested = xcall;
        live.store
            .set_epoch_deadline(limit_ms.div_ceil(TICK.as_millis() as u64).max(1));
        let _ = live
            .store
            .set_fuel(self.cfg.limits.fuel.unwrap_or(DEFAULT_BG_FUEL));
        let r = {
            let Live { store, g } = live;
            tokio::time::timeout(
                Duration::from_millis(limit_ms),
                f(g, store, std::marker::PhantomData),
            )
            .await
        };
        let denied = std::mem::take(&mut *denied_arc.lock().unwrap());
        let (out, result) = match r {
            Ok(Ok(v)) => (Ok((v, denied)), "ok"),
            Ok(Err(e)) => {
                *slot = None;
                let k = trap_kind(&e);
                (Err(with_denied(explain_trap(e, &self.cfg), &denied)), k)
            }
            Err(_) => {
                *slot = None;
                (
                    Err(with_denied(
                        anyhow!("timed out after {limit_ms} ms"),
                        &denied,
                    )),
                    "timeout",
                )
            }
        };
        warren_observability::metrics::global().plugin_call(
            &self.cfg.name,
            hook,
            result,
            t0.elapsed(),
        );
        out
    }

    /// `query-log-ext.batch` (events + tags) when exported, else `query-log.batch`.
    pub async fn log_batch(&self, events: &[(ex::query_log::QueryEvent, u32)]) -> Result<()> {
        if self.exports.log_ext {
            let tagged: Vec<_> = events
                .iter()
                .map(|(event, tags)| ex::query_log_ext::TaggedEvent {
                    event: event.clone(),
                    tags: *tags,
                })
                .collect();
            return self.log_batch_tagged(&tagged).await;
        }
        let plain: Vec<_> = events.iter().map(|(e, _)| e.clone()).collect();
        let plain = &plain;
        let (res, denied) = self
            .bg_call(LOG, false, |g, s, _| {
                Box::pin(async move {
                    g.log
                        .as_ref()
                        .expect("export checked")
                        .call_batch(s, plain)
                        .await
                })
            })
            .await?;
        res.map_err(|e| with_denied(anyhow!("{e}"), &denied))
    }

    /// Zero-clone hot flush path for `query-log-ext` (falls back to `query-log` for legacy plugins).
    pub(crate) async fn log_batch_tagged(
        &self,
        events: &[ex::query_log_ext::TaggedEvent],
    ) -> Result<()> {
        if self.exports.log_ext {
            let (res, denied) = self
                .bg_call(LOG, false, |g, s, _| {
                    Box::pin(async move {
                        g.log_ext
                            .as_ref()
                            .expect("export checked")
                            .call_batch(s, events)
                            .await
                    })
                })
                .await?;
            return res.map_err(|e| with_denied(anyhow!("{e}"), &denied));
        }
        let plain: Vec<_> = events.iter().map(|e| e.event.clone()).collect();
        let plain = &plain;
        let (res, denied) = self
            .bg_call(LOG, false, |g, s, _| {
                Box::pin(async move {
                    g.log
                        .as_ref()
                        .expect("export checked")
                        .call_batch(s, plain)
                        .await
                })
            })
            .await?;
        res.map_err(|e| with_denied(anyhow!("{e}"), &denied))
    }

    pub async fn on_event(&self, e: &ex::events::Event) -> Result<()> {
        self.bg_call(EVENTS, false, |g, s, _| {
            Box::pin(async move {
                g.events
                    .as_ref()
                    .expect("export checked")
                    .call_on(s, e)
                    .await
            })
        })
        .await
        .map(|((), _)| ())
    }

    pub async fn control(&self, method: &str, params: &str) -> Result<String> {
        self.control_as(method, params, false).await
    }

    /// `control.call`; `xcall` = invoked through `host.call-plugin` (no further calls,
    /// bounded wait for the background instance).
    pub async fn control_as(&self, method: &str, params: &str, xcall: bool) -> Result<String> {
        if !self.exports.control {
            bail!("plugin {} does not export control", self.cfg.name);
        }
        let (res, denied) = self
            .bg_call(CONTROL, xcall, |g, s, _| {
                Box::pin(async move {
                    g.control
                        .as_ref()
                        .expect("export checked")
                        .call_call(s, method, params)
                        .await
                })
            })
            .await?;
        res.map_err(|e| with_denied(anyhow!("{e}"), &denied))
    }

    /// Background `blocklist-source.fetch` in a fresh instance (bounded by `bg_timeout_ms`).
    pub async fn fetch_blocklist(&self) -> Result<ex::blocklist_source::ListData> {
        let (Live { mut store, g }, _) = self.spawn_live().await?;
        let bl = g
            .blocklist
            .as_ref()
            .context("plugin does not export blocklist-source")?;
        store.data_mut().bg = true;
        store.set_epoch_deadline(self.bg_ticks());
        let fut = bl.call_fetch(&mut store);
        let r =
            tokio::time::timeout(Duration::from_millis(self.cfg.limits.bg_timeout_ms), fut).await;
        let denied = std::mem::take(&mut *store.data().hooks.denied.lock().unwrap());
        let out: Result<_> = match r {
            Ok(r) => r
                .map_err(|e| explain_trap(e, &self.cfg))
                .and_then(|r| r.map_err(|e| anyhow!("{e}"))),
            Err(_) => Err(anyhow!(
                "timed out after {} ms",
                self.cfg.limits.bg_timeout_ms
            )),
        };
        match out {
            Err(e) if !denied.is_empty() => Err(e.context(format!(
                "http request denied (not in allow_http): {}",
                denied.join(", ")
            ))),
            r => r,
        }
    }

    /// Background `rules.refresh` in a fresh instance (bounded by `bg_timeout_ms`).
    pub async fn refresh(&self) -> Result<Vec<RewriteRule>> {
        let (Live { mut store, g }, _) = self.spawn_live().await?;
        store.data_mut().bg = true;
        store.set_epoch_deadline(self.bg_ticks());
        let timeout = Duration::from_millis(self.cfg.limits.bg_timeout_ms);
        let r = if let Some(vr) = g.view_rules.as_ref() {
            tokio::time::timeout(timeout, vr.call_refresh(&mut store)).await
        } else {
            let rules = g.rules.as_ref().context("plugin does not export rules")?;
            let wrap = |v: Vec<types::Rule>| {
                v.into_iter()
                    .map(|rule| ex::view_rules::ViewRule {
                        rule,
                        views: vec![],
                        answers: vec![],
                    })
                    .collect()
            };
            tokio::time::timeout(timeout, rules.call_refresh(&mut store))
                .await
                .map(|r| r.map(|r| r.map(wrap)))
        };
        let denied = std::mem::take(&mut *store.data().hooks.denied.lock().unwrap());
        let raw: Result<Vec<_>> = match r {
            Ok(r) => r
                .map_err(|e| explain_trap(e, &self.cfg))
                .and_then(|r| r.map_err(|e| anyhow!("{e}"))),
            Err(_) => Err(anyhow!(
                "timed out after {} ms",
                self.cfg.limits.bg_timeout_ms
            )),
        };
        let raw = match raw {
            // The guest usually sees only a generic stream error; name the denied host.
            Err(e) if !denied.is_empty() => {
                return Err(e.context(format!(
                    "http request denied (not in allow_http): {}",
                    denied.join(", ")
                )));
            }
            r => r?,
        };
        convert_view_rules(raw)
    }
}

/// Convert `view-rules` output: each base rule plus its view scoping.
pub(crate) fn convert_view_rules(raw: Vec<ex::view_rules::ViewRule>) -> Result<Vec<RewriteRule>> {
    let mut out = Vec::with_capacity(raw.len());
    for vr in raw {
        let mut rule = convert_rules(vec![vr.rule])?.pop().expect("one rule");
        rule.view.views = vr.views;
        for (view, ips) in vr.answers {
            let ips = ips
                .iter()
                .map(|s| {
                    s.parse::<IpAddr>().with_context(|| {
                        format!("rule {}: view {view}: bad ip {s:?}", rule.pattern)
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            match &mut rule.target {
                RewriteTarget::Answer { ips: base, .. } if view == warren_config::DEFAULT_VIEW => {
                    *base = ips
                }
                RewriteTarget::Answer { .. } => {
                    rule.view.answers.insert(view, ips);
                }
                RewriteTarget::Upstream => bail!(
                    "rule {}: per-view answers need an answer target",
                    rule.pattern
                ),
            }
        }
        out.push(rule);
    }
    Ok(out)
}

fn with_denied(err: anyhow::Error, denied: &[String]) -> anyhow::Error {
    if denied.is_empty() {
        err
    } else {
        err.context(format!(
            "http request denied (not in allow_http): {}",
            denied.join(", ")
        ))
    }
}

fn trap_kind(e: &wasmtime::Error) -> &'static str {
    match e.downcast_ref::<wasmtime::Trap>() {
        Some(wasmtime::Trap::OutOfFuel) => "fuel",
        Some(wasmtime::Trap::Interrupt) => "timeout",
        _ => "error",
    }
}

fn explain_trap(e: wasmtime::Error, cfg: &PluginConfig) -> anyhow::Error {
    match e.downcast_ref::<wasmtime::Trap>() {
        Some(wasmtime::Trap::OutOfFuel) => {
            anyhow!("out of fuel (limits.fuel = {:?})", cfg.limits.fuel)
        }
        Some(wasmtime::Trap::Interrupt) => {
            anyhow!("timed out after {} ms (cpu)", cfg.limits.bg_timeout_ms)
        }
        _ => anyhow!("{e:#}"),
    }
}

fn explain_trap_hot(e: wasmtime::Error, cfg: &PluginConfig) -> anyhow::Error {
    match e.downcast_ref::<wasmtime::Trap>() {
        Some(wasmtime::Trap::OutOfFuel) => {
            anyhow!("out of fuel (limits.fuel = {:?})", cfg.limits.fuel)
        }
        Some(wasmtime::Trap::Interrupt) => {
            anyhow!("timed out after {} us (cpu)", cfg.limits.hot_timeout_us)
        }
        _ => anyhow!("{e:#}"),
    }
}

/// Minimal sandboxed state (no network) for the manifest probe.
fn placeholder_state(cfg: &PluginConfig, base_dir: &Path, state_dir: &Path) -> State2 {
    let mut wasi = wasmtime_wasi::WasiCtxBuilder::new();
    wasi.allow_ip_name_lookup(false)
        .allow_tcp(false)
        .allow_udp(false);
    State2 {
        wasi: wasi.build(),
        http: WasiHttpCtx::new(),
        table: ResourceTable::new(),
        hooks: AllowList::new(Arc::new(vec![])),
        limits: StoreLimitsBuilder::new()
            .memory_size((cfg.limits.memory_mb as usize) << 20)
            .instances(64)
            .tables(MAX_WASM_TABLES)
            .table_elements(MAX_WASM_TABLE_ELEMENTS)
            .trap_on_grow_failure(true)
            .build(),
        env: Arc::new(PluginEnv::new(cfg, base_dir, state_dir)),
        services: None,
        dns_allowed: false,
        net: None,
        caller: None,
        call_plugins: Default::default(),
        bg: false,
        nested: false,
        tls_conns: HashMap::new(),
        next_tls_id: 0,
    }
}

pub(crate) fn convert_rules(raw: Vec<types::Rule>) -> Result<Vec<RewriteRule>> {
    let mut out = Vec::with_capacity(raw.len());
    for r in raw {
        let pattern = normalize(&r.pattern);
        if pattern.is_empty() || pattern.trim_start_matches("*.").contains('*') {
            bail!("invalid rule pattern {:?}", r.pattern);
        }
        let target = match r.target {
            types::Target::Upstream => RewriteTarget::Upstream,
            types::Target::Answer(a) => {
                let ips = a
                    .ips
                    .iter()
                    .map(|s| {
                        s.parse::<IpAddr>()
                            .with_context(|| format!("rule {pattern}: bad ip {s:?}"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                if ips.is_empty() {
                    bail!("rule {pattern}: answer has no ips");
                }
                RewriteTarget::Answer { ips, ttl: a.ttl }
            }
        };
        out.push(RewriteRule {
            pattern,
            target,
            view: Default::default(),
        });
    }
    Ok(out)
}

/// Is this component a v0.2 plugin (exports `warren:plugin/lifecycle@0.2.0`)?
pub fn is_v2(component: &wasmtime::component::Component) -> bool {
    component
        .get_export_index(None, "warren:plugin/lifecycle@0.2.0")
        .is_some()
}

/// Link check + exported hooks (honouring an optional `manifest` export).
async fn probe_exports(
    cfg: &PluginConfig,
    component: &wasmtime::component::Component,
    base_dir: &Path,
    state_dir: &Path,
) -> Result<(InstancePre<State2>, Exports)> {
    let exported = |iface: &str| {
        component
            .get_export_index(None, format!("warren:plugin/{iface}@0.2.0").as_str())
            .is_some()
    };
    let pre = linker()?
        .instantiate_pre(component)
        .map_err(|e| anyhow!("linking plugin: {e:#}"))?;
    // Components may declare which exported hooks are real (SDK `full` world exports all).
    let declared: Option<Vec<String>> = if exported("manifest") {
        let idx = ex::manifest::GuestIndices::new(&pre)?;
        let limit_ms = cfg.limits.bg_timeout_ms;
        let ticks = limit_ms.div_ceil(TICK.as_millis() as u64).max(1);
        let mut store = Store::new(engine(), placeholder_state(cfg, base_dir, state_dir));
        store.limiter(|s| &mut s.limits);
        store.set_epoch_deadline(ticks);
        store.epoch_deadline_trap();
        store.set_fuel(cfg.limits.fuel.unwrap_or(DEFAULT_BG_FUEL))?;
        let fut = async {
            let inst = pre
                .instantiate_async(&mut store)
                .await
                .map_err(|e| anyhow!("{e:#}"))?;
            idx.load(&mut store, &inst)
                .map_err(|e| anyhow!("{e:#}"))?
                .call_hooks(&mut store)
                .await
                .map_err(|e| anyhow!("manifest: {e:#}"))
        };
        let hooks = match tokio::time::timeout(Duration::from_millis(limit_ms), fut).await {
            Ok(r) => r?,
            Err(_) => bail!("manifest.hooks timed out after {limit_ms} ms"),
        };
        Some(hooks)
    } else {
        None
    };
    let has = |iface: &str| {
        exported(iface)
            && declared
                .as_ref()
                .is_none_or(|d| d.iter().any(|h| h == iface))
    };
    // `hooks.allow` masks exports at load: a disallowed hot hook is never in the hot set.
    let ok = |hook: &str| cfg.hooks.allows(hook);
    let exports = Exports {
        rules: has("rules") && ok(RULES),
        view_rules: has("view-rules") && ok(RULES),
        filter: has("request-filter") && ok(FILTER),
        resolve: has("request-resolve") && ok(RESOLVE),
        block: has("request-block") && ok(BLOCK),
        post: has("response-post") && ok(POST),
        log: has("query-log") && ok(LOG),
        log_ext: has("query-log-ext") && ok(LOG),
        blocklist: has("blocklist-source") && ok(BLOCKLIST),
        events: has("events") && ok(EVENTS),
        control: has("control") && ok(CONTROL),
    };
    if !exports.rules
        && !exports.view_rules
        && !exports.hot()
        && !exports.log
        && !exports.log_ext
        && !exports.events
        && !exports.control
        && !exports.blocklist
    {
        bail!("component exports no hooks");
    }
    Ok((pre, exports))
}

/// Offline inspection of a v0.2 component (`POST /plugins/inspect`): exported hooks and the
/// config schema from a throwaway instance with no capabilities. `init` is never called.
pub(crate) async fn inspect(
    component: &wasmtime::component::Component,
    sandbox: &Path,
) -> Result<(Exports, serde_json::Value)> {
    let mut cfg: PluginConfig =
        serde_json::from_value(serde_json::json!({"name": "inspect", "path": "inspect.wasm"}))?;
    cfg.limits.bg_timeout_ms = 2_000;
    let (pre, exports) = probe_exports(&cfg, component, sandbox, sandbox).await?;
    let idx = ex::lifecycle::GuestIndices::new(&pre)?;
    let mut store = Store::new(engine(), placeholder_state(&cfg, sandbox, sandbox));
    store.limiter(|s| &mut s.limits);
    store.set_epoch_deadline(2000);
    store.epoch_deadline_trap();
    store.set_fuel(DEFAULT_BG_FUEL)?;
    let fut = async {
        let inst = pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| anyhow!("{e:#}"))?;
        idx.load(&mut store, &inst)
            .map_err(|e| anyhow!("{e:#}"))?
            .call_config_schema(&mut store)
            .await
            .map_err(|e| anyhow!("config-schema: {e:#}"))
    };
    let text =
        match tokio::time::timeout(Duration::from_millis(cfg.limits.bg_timeout_ms), fut).await {
            Ok(r) => r?,
            Err(_) => bail!(
                "config-schema timed out after {} ms",
                cfg.limits.bg_timeout_ms
            ),
        };
    Ok((
        exports,
        serde_json::from_str(&text).context("plugin config-schema is not JSON")?,
    ))
}

/// Load a v0.2 component: link check, schema validation, first `init` (also yields filters),
/// and pre-warm the instance pool.
pub async fn load(
    cfg: &PluginConfig,
    component: &wasmtime::component::Component,
    sha256: String,
    base_dir: &Path,
    state_dir: &Path,
    services: Option<Arc<dyn HostServices>>,
    caller: Option<Arc<dyn PluginCaller>>,
) -> Result<HotPlugin> {
    let (pre, exports) = probe_exports(cfg, component, base_dir, state_dir).await?;
    let idx = Indices {
        lifecycle: ex::lifecycle::GuestIndices::new(&pre)?,
        rules: if exports.rules {
            Some(ex::rules::GuestIndices::new(&pre)?)
        } else {
            None
        },
        view_rules: if exports.view_rules {
            Some(ex::view_rules::GuestIndices::new(&pre)?)
        } else {
            None
        },
        filter: if exports.filter {
            Some(ex::request_filter::GuestIndices::new(&pre)?)
        } else {
            None
        },
        resolve: if exports.resolve {
            Some(ex::request_resolve::GuestIndices::new(&pre)?)
        } else {
            None
        },
        block: if exports.block {
            Some(ex::request_block::GuestIndices::new(&pre)?)
        } else {
            None
        },
        post: if exports.post {
            Some(ex::response_post::GuestIndices::new(&pre)?)
        } else {
            None
        },
        log: if exports.log && !exports.log_ext {
            Some(ex::query_log::GuestIndices::new(&pre)?)
        } else {
            None
        },
        log_ext: if exports.log_ext {
            Some(ex::query_log_ext::GuestIndices::new(&pre)?)
        } else {
            None
        },
        blocklist: if exports.blocklist {
            Some(ex::blocklist_source::GuestIndices::new(&pre)?)
        } else {
            None
        },
        events: if exports.events {
            Some(ex::events::GuestIndices::new(&pre)?)
        } else {
            None
        },
        control: if exports.control {
            Some(ex::control::GuestIndices::new(&pre)?)
        } else {
            None
        },
    };
    let mut p = HotPlugin {
        cfg: cfg.clone(),
        sha256,
        schema: serde_json::Value::Null,
        exports,
        filters: Filters::default(),
        pre,
        idx,
        env: Arc::new(PluginEnv::new(cfg, base_dir, state_dir)),
        allow_http: AllowList::from_caps(&cfg.capabilities),
        allow_net: {
            // Names resolve now (best effort, warned on failure) and again on each
            // `net.resolve`, so a load never fails because a container is briefly down.
            let n = NetAllow::new(&cfg.name, &cfg.capabilities.allow_net);
            n.resolve_all().await;
            Arc::new(n)
        },
        services,
        caller,
        call_plugins: Arc::new(cfg.capabilities.call_plugins.clone()),
        idle: Mutex::new(vec![]),
        hot_slots: tokio::sync::Semaphore::new(cfg.limits.instances.max(1).saturating_mul(2)),
        bg: tokio::sync::Mutex::new(None),
        failures: Default::default(),
        open_until_ms: AtomicU64::new(0),
        trips: AtomicU64::new(0),
        epoch0: Instant::now(),
    };
    // Schema from a throwaway instance (init not called yet), bounded by bg_timeout_ms.
    let mut store = p.new_store(p.bg_ticks())?;
    let schema_fut = async {
        let g = p
            .instantiate(&mut store)
            .await
            .map_err(|e| anyhow!("{e:#}"))?;
        g.lifecycle
            .call_config_schema(&mut store)
            .await
            .map_err(|e| anyhow!("config-schema: {e:#}"))
    };
    let schema_text =
        match tokio::time::timeout(Duration::from_millis(cfg.limits.bg_timeout_ms), schema_fut)
            .await
        {
            Ok(r) => r?,
            Err(_) => bail!(
                "config-schema timed out after {} ms",
                cfg.limits.bg_timeout_ms
            ),
        };
    drop(store);
    let schema: serde_json::Value =
        serde_json::from_str(&schema_text).context("plugin config-schema is not JSON")?;
    super::runtime::validate_config(&schema, &cfg.config)?;
    p.schema = schema;
    let (live, f) = p.spawn_live().await?;
    p.filters = Filters::from_wit(f)?;
    if p.exports.hot() {
        let mut idle = vec![live];
        for _ in 1..cfg.limits.instances {
            idle.push(p.spawn_live().await?.0);
        }
        *p.idle.get_mut().unwrap() = idle;
    }
    Ok(p)
}

#[cfg(test)]
mod view_rule_tests {
    use super::*;

    #[test]
    fn view_rules_convert() {
        let rule = |t| types::Rule {
            pattern: "Jf.Example.".into(),
            target: t,
        };
        let ans = |ips: &[&str]| {
            types::Target::Answer(types::Answer {
                ips: ips.iter().map(|s| s.to_string()).collect(),
                ttl: 60,
            })
        };
        let out = convert_view_rules(vec![ex::view_rules::ViewRule {
            rule: rule(ans(&["203.0.113.1"])),
            views: vec!["lan".into(), "tailnet".into()],
            answers: vec![
                ("lan".into(), vec!["192.168.0.2".into()]),
                ("default".into(), vec!["203.0.113.9".into()]),
            ],
        }])
        .unwrap();
        assert_eq!(out[0].pattern, "jf.example");
        assert_eq!(out[0].view.views, ["lan", "tailnet"]);
        assert_eq!(
            out[0].target,
            RewriteTarget::Answer {
                ips: vec!["203.0.113.9".parse().unwrap()],
                ttl: 60
            }
        );
        assert_eq!(
            out[0].view.answers["lan"],
            vec!["192.168.0.2".parse::<IpAddr>().unwrap()]
        );
        let bad = |answers: Vec<(String, Vec<String>)>, t| {
            convert_view_rules(vec![ex::view_rules::ViewRule {
                rule: rule(t),
                views: vec![],
                answers,
            }])
        };
        assert!(bad(vec![("lan".into(), vec!["nope".into()])], ans(&["1.1.1.1"])).is_err());
        assert!(
            bad(
                vec![("lan".into(), vec!["1.1.1.1".into()])],
                types::Target::Upstream
            )
            .is_err()
        );
        assert!(
            bad(vec![], types::Target::Upstream).unwrap()[0]
                .view
                .is_empty()
        );
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn make_state(caps: super::super::config::CapabilitiesConfig, bg: bool) -> State2 {
        let cfg: PluginConfig = serde_json::from_value(serde_json::json!({
            "name": "tls-test",
            "path": "tls-test.wasm",
            "capabilities": caps,
        }))
        .unwrap();
        let tmp = std::env::temp_dir();
        let mut st = placeholder_state(&cfg, &tmp, &tmp);
        st.hooks = AllowList::from_caps(&cfg.capabilities);
        st.net = Some(Arc::new(NetAllow::new(
            &cfg.name,
            &cfg.capabilities.allow_net,
        )));
        st.bg = bg;
        st
    }

    fn make_self_signed() -> (Arc<rustls::ServerConfig>, String) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let der = cert.cert.der().clone();
        let pin = hex::encode(Sha256::digest(der.as_ref()));
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        // ring is kept for static musl cross-compilation
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der], key)
            .unwrap();
        (Arc::new(srv_cfg), pin)
    }

    #[tokio::test]
    async fn tls_rejects_hot_hooks_disallowed_hosts_and_bad_verify() {
        let caps = super::super::config::CapabilitiesConfig {
            allow_net: vec!["127.0.0.1:5432".into()],
            ..Default::default()
        };

        let mut hot_st = make_state(caps.clone(), false);
        let err = tls::Host::connect(
            &mut hot_st,
            "127.0.0.1".into(),
            5432,
            None,
            "full".into(),
            true,
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(err.contains("background hooks"), "{err}");
        assert!(
            tls::Host::write(&mut hot_st, 1, b"hi".to_vec())
                .await
                .unwrap()
                .unwrap_err()
                .contains("background hooks")
        );
        assert!(
            tls::Host::read(&mut hot_st, 1, 16)
                .await
                .unwrap()
                .unwrap_err()
                .contains("background hooks")
        );

        let mut bg_st = make_state(caps, true);
        let err = tls::Host::connect(
            &mut bg_st,
            "127.0.0.1".into(),
            5433,
            None,
            "full".into(),
            true,
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(err.contains("allow_net"), "{err}");

        let err = tls::Host::connect(
            &mut bg_st,
            "127.0.0.1".into(),
            5432,
            None,
            "bogus".into(),
            true,
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(err.contains("invalid tls verify mode"), "{err}");
    }

    #[tokio::test]
    async fn tls_pg_ssl_request_accept_pin_verify_and_roundtrip() {
        let (srv_cfg, pin) = make_self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(srv_cfg);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let mut req = [0u8; 8];
                    if tcp.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    assert_eq!(req, PG_SSL_REQUEST);
                    if tcp.write_all(b"S").await.is_err() {
                        return;
                    }
                    let Ok(mut tls_s) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 64];
                    if let Ok(n) = tls_s.read(&mut buf).await
                        && n > 0
                    {
                        let mut reply = b"pong:".to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        let _ = tls_s.write_all(&reply).await;
                        let _ = tls_s.flush().await;
                    }
                });
            }
        });

        let allow = vec![format!("127.0.0.1:{port}")];

        // 1. Matching tls_pins succeeds with verify="full", round-trips, and closes cleanly.
        let mut caps = super::super::config::CapabilitiesConfig {
            allow_net: allow.clone(),
            ..Default::default()
        };
        caps.tls_pins
            .insert(format!("127.0.0.1:{port}"), pin.clone());
        let mut st = make_state(caps, true);
        let h = tls::Host::connect(
            &mut st,
            "127.0.0.1".into(),
            port,
            Some("localhost".into()),
            "full".into(),
            true,
        )
        .await
        .unwrap()
        .expect("pinned TLS connect should succeed");
        tls::Host::write(&mut st, h, b"hello".to_vec())
            .await
            .unwrap()
            .unwrap();
        let got = tls::Host::read(&mut st, h, 64).await.unwrap().unwrap();
        assert_eq!(got, b"pong:hello");
        tls::Host::close(&mut st, h).unwrap();
        assert!(
            tls::Host::read(&mut st, h, 64)
                .await
                .unwrap()
                .unwrap_err()
                .contains("unknown tls handle")
        );

        // 2. Wrong pin fails handshake.
        let mut bad_caps = super::super::config::CapabilitiesConfig {
            allow_net: allow.clone(),
            ..Default::default()
        };
        bad_caps
            .tls_pins
            .insert(format!("127.0.0.1:{port}"), "00".repeat(32));
        let mut bad_st = make_state(bad_caps, true);
        assert!(
            tls::Host::connect(
                &mut bad_st,
                "127.0.0.1".into(),
                port,
                Some("localhost".into()),
                "full".into(),
                true,
            )
            .await
            .unwrap()
            .is_err()
        );

        // 3. Without pin: verify="full" and verify="ca" reject self-signed, verify="none" accepts.
        let plain_caps = super::super::config::CapabilitiesConfig {
            allow_net: allow.clone(),
            ..Default::default()
        };
        let mut plain_st = make_state(plain_caps, true);
        assert!(
            tls::Host::connect(
                &mut plain_st,
                "127.0.0.1".into(),
                port,
                Some("localhost".into()),
                "full".into(),
                true,
            )
            .await
            .unwrap()
            .is_err()
        );
        assert!(
            tls::Host::connect(
                &mut plain_st,
                "127.0.0.1".into(),
                port,
                Some("localhost".into()),
                "ca".into(),
                true,
            )
            .await
            .unwrap()
            .is_err()
        );
        let h_none = tls::Host::connect(
            &mut plain_st,
            "127.0.0.1".into(),
            port,
            None,
            "none".into(),
            true,
        )
        .await
        .unwrap()
        .expect("verify=none should accept self-signed");
        tls::Host::write(&mut plain_st, h_none, b"ok".to_vec())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            tls::Host::read(&mut plain_st, h_none, 64)
                .await
                .unwrap()
                .unwrap(),
            b"pong:ok"
        );
        tls::Host::close(&mut plain_st, h_none).unwrap();

        // 4. capabilities.insecure_tls allows verify="full" against self-signed.
        let insec_caps = super::super::config::CapabilitiesConfig {
            allow_net: allow,
            insecure_tls: vec!["127.0.0.1".into()],
            ..Default::default()
        };
        let mut insec_st = make_state(insec_caps, true);
        let h_insec = tls::Host::connect(
            &mut insec_st,
            "127.0.0.1".into(),
            port,
            None,
            "full".into(),
            true,
        )
        .await
        .unwrap()
        .expect("insecure_tls should accept self-signed");
        tls::Host::close(&mut insec_st, h_insec).unwrap();

        srv.abort();
    }

    #[tokio::test]
    async fn tls_pg_ssl_request_refused_returns_server_no_ssl() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            // First connection: refuse with 'N'.
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 8];
            tcp.read_exact(&mut req).await.unwrap();
            assert_eq!(req, PG_SSL_REQUEST);
            tcp.write_all(b"N").await.unwrap();

            // Second connection: unexpected byte 'E'.
            let (mut tcp2, _) = listener.accept().await.unwrap();
            tcp2.read_exact(&mut req).await.unwrap();
            assert_eq!(req, PG_SSL_REQUEST);
            tcp2.write_all(b"E").await.unwrap();
        });

        let caps = super::super::config::CapabilitiesConfig {
            allow_net: vec![format!("127.0.0.1:{port}")],
            ..Default::default()
        };
        let mut st = make_state(caps, true);

        let err = tls::Host::connect(&mut st, "127.0.0.1".into(), port, None, "none".into(), true)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err, "server_no_ssl");

        let err2 = tls::Host::connect(&mut st, "127.0.0.1".into(), port, None, "none".into(), true)
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            err2.contains("unexpected PostgreSQL SSLRequest reply"),
            "{err2}"
        );

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn tls_direct_connect_and_max_conns_cap() {
        let (srv_cfg, pin) = make_self_signed();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(srv_cfg);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls_s) = acc.accept(tcp).await {
                        let mut buf = [0u8; 16];
                        let _ = tls_s.read(&mut buf).await;
                    }
                });
            }
        });

        let mut caps = super::super::config::CapabilitiesConfig {
            allow_net: vec![format!("127.0.0.1:{port}")],
            ..Default::default()
        };
        caps.tls_pins.insert("127.0.0.1".into(), pin);
        let mut st = make_state(caps, true);

        let mut handles = Vec::new();
        for _ in 0..TLS_MAX_CONNS {
            let h = tls::Host::connect(
                &mut st,
                "127.0.0.1".into(),
                port,
                None,
                "full".into(),
                false,
            )
            .await
            .unwrap()
            .unwrap();
            handles.push(h);
        }
        let err = tls::Host::connect(
            &mut st,
            "127.0.0.1".into(),
            port,
            None,
            "full".into(),
            false,
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(err.contains("too many open tls connections"), "{err}");

        // Closing one frees a slot.
        tls::Host::close(&mut st, handles.pop().unwrap()).unwrap();
        let h = tls::Host::connect(
            &mut st,
            "127.0.0.1".into(),
            port,
            None,
            "full".into(),
            false,
        )
        .await
        .unwrap()
        .unwrap();
        tls::Host::close(&mut st, h).unwrap();
        for h in handles {
            tls::Host::close(&mut st, h).unwrap();
        }
        srv.abort();
    }
}
