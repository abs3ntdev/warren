//! wasmtime host for `rule-provider` components (WASI 0.2 + restricted `wasi:http`).
//!
//! Sandbox: no preopened dirs, no env, no args, no sockets / name lookup. `wasi:http`
//! outgoing requests are checked against `capabilities.allow_http` before any connection.
//! Every call runs in a fresh store with a memory limit, an optional fuel budget and a
//! wall-clock deadline (epoch interruption for CPU, tokio timeout for awaited I/O).

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Config as WtConfig, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpHooks, WasiHttpView};

use super::config::PluginConfig;
use warren_dns_data::rewrite::{RewriteRule, RewriteTarget, normalize};

mod bindings {
    wasmtime::component::bindgen!({
        world: "rule-provider",
        path: "../../wit",
        exports: { default: async },
    });
}

use bindings::warren::plugin::{host, kv, types};

/// Epoch tick used for CPU deadlines (hot-hook deadlines round up to this granularity).
pub(crate) const TICK: Duration = Duration::from_millis(1);

/// Generous finite default fuel budget when `limits.fuel` is unset, ensuring infinite loops trap
/// cleanly without tripping legitimate plugins or short epoch-timeout tests.
pub(crate) const DEFAULT_BG_FUEL: u64 = 10_000_000_000;
/// Maximum number of WebAssembly tables per plugin store (guards against table-grow OOM).
pub(crate) const MAX_WASM_TABLES: usize = 16;
/// Maximum elements per WebAssembly table in a plugin store (guards against table-grow OOM).
pub(crate) const MAX_WASM_TABLE_ELEMENTS: usize = 100_000;

/// Shared engine: async, fuel metering and epoch interruption enabled.
pub fn engine() -> &'static Engine {
    static ENGINE: LazyLock<Engine> = LazyLock::new(|| {
        let mut c = WtConfig::new();
        c.consume_fuel(true).epoch_interruption(true);
        let e = Engine::new(&c).expect("wasmtime engine");
        let weak = e.weak();
        std::thread::Builder::new()
            .name("warren-wasm-epoch".into())
            .spawn(move || {
                while let Some(e) = weak.upgrade() {
                    e.increment_epoch();
                    drop(e);
                    std::thread::sleep(TICK);
                }
            })
            .expect("epoch thread");
        e
    });
    &ENGINE
}

/// Plugin-emitted metric series: rendered text key -> (plugin name, value).
#[derive(Default)]
pub struct PluginMetrics {
    counters: BTreeMap<String, (String, f64)>,
    gauges: BTreeMap<String, (String, f64)>,
}

pub fn metrics() -> &'static Mutex<PluginMetrics> {
    static M: LazyLock<Mutex<PluginMetrics>> = LazyLock::new(Default::default);
    &M
}

/// Remove all plugin-emitted metric series owned by `plugin`.
pub fn remove_metrics(plugin: &str) {
    let mut m = metrics().lock().unwrap();
    m.counters.retain(|_, (p, _)| p != plugin);
    m.gauges.retain(|_, (p, _)| p != plugin);
}

fn metric_ident(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn series(prefix: &str, plugin: &str, name: &str, labels: &[(String, String)]) -> String {
    // Deduplicate normalized label names (e.g. `a-b` and `a_b` both map to `a_b`).
    let mut dedup: BTreeMap<String, &str> = BTreeMap::new();
    for (k, v) in labels {
        let k = metric_ident(k);
        if k != "plugin" && !k.is_empty() {
            dedup.insert(k, v.as_str());
        }
    }
    let mut l = format!("plugin=\"{}\"", esc(plugin));
    for (k, v) in dedup {
        l += &format!(",{k}=\"{}\"", esc(v));
    }
    format!("warren_plugin_{}{prefix}{{{l}}}", metric_ident(name))
}

/// Prometheus text for all plugin metrics.
pub fn render_metrics(o: &mut String) {
    use std::fmt::Write;
    let m = metrics().lock().unwrap();
    for (k, (_, v)) in &m.counters {
        let _ = writeln!(o, "{k} {v}");
    }
    for (k, (_, v)) in &m.gauges {
        let _ = writeln!(o, "{k} {v}");
    }
}

/// Per-call host state.
pub(crate) struct State {
    wasi: WasiCtx,
    http: WasiHttpCtx,
    table: ResourceTable,
    hooks: AllowList,
    limits: StoreLimits,
    plugin: Arc<PluginEnv>,
}

type KvCache = Mutex<Option<BTreeMap<String, String>>>;

// Replacement init can read KV while the previous instance still has batches to
// flush. Serialize both generations' reads and writes on the same live cache.
fn shared_kv(path: &Path) -> Arc<KvCache> {
    static LIVE: LazyLock<Mutex<BTreeMap<PathBuf, Weak<KvCache>>>> =
        LazyLock::new(Default::default);
    let mut live = LIVE.lock().unwrap();
    if let Some(kv) = live.get(path).and_then(Weak::upgrade) {
        return kv;
    }
    live.retain(|_, kv| kv.strong_count() != 0);
    let kv = Arc::new(Mutex::new(None));
    live.insert(path.to_owned(), Arc::downgrade(&kv));
    kv
}

/// Per-plugin environment shared by all calls and instances.
pub struct PluginEnv {
    pub name: String,
    pub secrets: BTreeMap<String, super::config::SecretSource>,
    pub base_dir: PathBuf,
    pub kv_file: Option<PathBuf>,
    /// In-memory kv (loaded once, written through to `kv_file`), shared by every instance.
    kv: Arc<KvCache>,
}

impl WasiView for State {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for State {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.hooks,
        }
    }
}

/// `wasi:http` hooks: deny every request whose authority is not allowlisted.
#[derive(Clone)]
pub(crate) struct AllowList {
    hosts: Arc<Vec<String>>,
    /// Hosts whose TLS certificate is pinned or not verified (`tls_pins` / `insecure_tls`).
    tls: Arc<BTreeMap<String, super::tls_pin::TlsMode>>,
    /// URIs denied during this call; appended to the call's error so the cause is visible
    /// even when the guest only sees a generic stream error.
    pub(crate) denied: Arc<Mutex<Vec<String>>>,
}

/// Parse an `allow_http` / `tls_pins` / `insecure_tls` entry into `(lowercase_host, Option<port>)`.
fn parse_host_port(entry: &str) -> Option<(String, Option<u16>)> {
    let s = entry.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        if h.is_empty() {
            return None;
        }
        let port = if after.is_empty() {
            None
        } else {
            let p = after.strip_prefix(':')?;
            Some(p.parse::<u16>().ok()?)
        };
        return Some((h.to_ascii_lowercase(), port));
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((s.to_ascii_lowercase(), None));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if h.is_empty() {
            return None;
        }
        let port = p.parse::<u16>().ok()?;
        Some((h.to_ascii_lowercase(), Some(port)))
    } else {
        Some((s.to_ascii_lowercase(), None))
    }
}

fn tls_key(entry: &str) -> String {
    match parse_host_port(entry) {
        Some((h, Some(p))) => format!("{}:{p}", h.trim_end_matches('.')),
        Some((h, None)) => h.trim_end_matches('.').to_string(),
        None => entry.trim().trim_end_matches('.').to_ascii_lowercase(),
    }
}

impl AllowList {
    fn allows(&self, uri: &http::Uri) -> bool {
        let Some(a) = uri.authority() else {
            return false;
        };
        let host = a
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let effective_port = a.port_u16().or_else(|| {
            if uri.scheme() == Some(&http::uri::Scheme::HTTPS) {
                Some(443)
            } else if uri.scheme() == Some(&http::uri::Scheme::HTTP) {
                Some(80)
            } else {
                None
            }
        });
        self.hosts.iter().any(|e| {
            let Some((eh, ep)) = parse_host_port(e) else {
                return false;
            };
            eh == host && (ep.is_none() || ep == effective_port)
        })
    }
}

impl AllowList {
    pub(crate) fn new(hosts: Arc<Vec<String>>) -> Self {
        Self {
            hosts,
            tls: Default::default(),
            denied: Default::default(),
        }
    }

    /// From plugin capabilities (`allow_http`, `tls_pins`, `insecure_tls`).
    pub(crate) fn from_caps(c: &super::config::CapabilitiesConfig) -> Self {
        use super::tls_pin::TlsMode;
        let mut tls = BTreeMap::new();
        for h in &c.insecure_tls {
            tls.insert(tls_key(h), TlsMode::Insecure);
        }
        for (h, pin) in &c.tls_pins {
            tls.insert(
                tls_key(h),
                TlsMode::Pin(pin.replace(':', "").to_ascii_lowercase()),
            );
        }
        Self {
            hosts: Arc::new(c.allow_http.clone()),
            tls: Arc::new(tls),
            denied: Default::default(),
        }
    }

    /// Fresh per-store copy (own `denied` list, shared config).
    pub(crate) fn fresh(&self) -> Self {
        Self {
            hosts: self.hosts.clone(),
            tls: self.tls.clone(),
            denied: Default::default(),
        }
    }

    /// Look up `tls_pins` / `insecure_tls` override for `host:port` or bare `host`.
    pub(crate) fn tls_mode_for(&self, host: &str, port: u16) -> Option<super::tls_pin::TlsMode> {
        if self.tls.is_empty() {
            return None;
        }
        let h = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let with_port = format!("{h}:{port}");
        self.tls
            .get(&with_port)
            .or_else(|| self.tls.get(&h))
            .cloned()
    }

    fn tls_mode(&self, uri: &http::Uri) -> Option<super::tls_pin::TlsMode> {
        if uri.scheme() != Some(&http::uri::Scheme::HTTPS) || self.tls.is_empty() {
            return None;
        }
        let a = uri.authority()?;
        self.tls_mode_for(a.host(), a.port_u16().unwrap_or(443))
    }
}

pub(crate) fn record_counter(plugin: &str, name: &str, labels: &[(String, String)], n: u64) {
    let k = series("_total", plugin, name, labels);
    let mut m = metrics().lock().unwrap();
    if m.counters.len() < 10_000 || m.counters.contains_key(&k) {
        m.counters
            .entry(k)
            .or_insert_with(|| (plugin.to_string(), 0.0))
            .1 += n as f64;
    }
}

pub(crate) fn record_gauge(plugin: &str, name: &str, labels: &[(String, String)], value: f64) {
    let k = series("", plugin, name, labels);
    let mut m = metrics().lock().unwrap();
    if m.gauges.len() < 10_000 || m.gauges.contains_key(&k) {
        m.gauges.insert(k, (plugin.to_string(), value));
    }
}

/// Validate plugin `config` against the plugin's own JSON Schema.
pub fn validate_config(schema: &serde_json::Value, config: &serde_json::Value) -> Result<()> {
    let validator = jsonschema::validator_for(schema)
        .map_err(|e| anyhow!("plugin config-schema is invalid: {e}"))?;
    let errs: Vec<String> = validator
        .iter_errors(config)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    if !errs.is_empty() {
        bail!("config does not match plugin schema: {}", errs.join("; "));
    }
    Ok(())
}

/// Returns `true` if `ip` is a loopback, private, link-local, unspecified, broadcast, or
/// multicast address that a plugin HTTP hostname must not resolve to (SSRF / DNS-rebinding guard).
pub(crate) fn is_forbidden_resolved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.octets()[0] == 0
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_resolved_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
                || v6.is_multicast()
        }
    }
}

impl WasiHttpHooks for AllowList {
    fn send_request(
        &mut self,
        request: http::Request<wasmtime_wasi_http::WasiBody>,
        options: Option<wasmtime_wasi_http::RequestOptions>,
        fut: Box<
            dyn Future<Output = wasmtime_wasi_http::Result<(), wasmtime_wasi_http::Error>> + Send,
        >,
    ) -> Box<
        dyn Future<
                Output = wasmtime_wasi_http::Result<(
                    http::Response<wasmtime_wasi_http::WasiBody>,
                    Box<
                        dyn Future<
                                Output = wasmtime_wasi_http::Result<(), wasmtime_wasi_http::Error>,
                            > + Send,
                    >,
                )>,
            > + Send,
    > {
        _ = fut;
        if !self.allows(request.uri()) {
            tracing::warn!(target: "warren::plugin", uri = %request.uri(), "plugin http request denied (not in allow_http)");
            let mut d = self.denied.lock().unwrap();
            if d.len() < 8 {
                d.push(
                    request
                        .uri()
                        .authority()
                        .map(|a| a.to_string())
                        .unwrap_or_default(),
                );
            }
            return Box::new(async { Err(wasmtime_wasi_http::Error::HttpRequestDenied) });
        }
        let Some(auth) = request.uri().authority() else {
            return Box::new(async { Err(wasmtime_wasi_http::Error::HttpRequestUriInvalid) });
        };
        let is_https = match request.uri().scheme() {
            Some(s) if *s == http::uri::Scheme::HTTPS => true,
            Some(s) if *s == http::uri::Scheme::HTTP => false,
            _ => {
                return Box::new(async { Err(wasmtime_wasi_http::Error::HttpRequestUriInvalid) });
            }
        };
        let host = auth
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = auth.port_u16().unwrap_or(if is_https { 443 } else { 80 });
        let tls = if is_https {
            match self.tls_mode(request.uri()) {
                Some(mode) => super::tls_pin::TransportTls::Custom(mode),
                None => super::tls_pin::TransportTls::WebPki,
            }
        } else {
            super::tls_pin::TransportTls::None
        };
        Box::new(async move {
            let ct = options
                .and_then(|o| o.connect_timeout)
                .unwrap_or(Duration::from_secs(30));
            let addrs = if let Ok(ip) = host.parse::<IpAddr>() {
                // Literal IP already matched `capabilities.allow_http` explicitly (e.g. LAN
                // appliances or loopback test servers).
                vec![std::net::SocketAddr::new(ip, port)]
            } else {
                let resolved =
                    tokio::time::timeout(ct, tokio::net::lookup_host((host.as_str(), port)))
                        .await
                        .map_err(|_| wasmtime_wasi_http::Error::ConnectionTimeout)?
                        .map_err(wasmtime_wasi_http::Error::Connect)?;
                let addrs: Vec<std::net::SocketAddr> = resolved.collect();
                if addrs.is_empty() {
                    return Err(wasmtime_wasi_http::Error::Connect(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "hostname resolved to no addresses",
                    )));
                }
                for sa in &addrs {
                    if is_forbidden_resolved_ip(sa.ip()) {
                        tracing::warn!(
                            target: "warren::plugin",
                            host = %host,
                            resolved_ip = %sa.ip(),
                            "plugin http request denied (hostname resolved to forbidden private/local IP)"
                        );
                        return Err(wasmtime_wasi_http::Error::HttpRequestDenied);
                    }
                }
                addrs
            };
            super::tls_pin::send_pinned(request, options, addrs, tls).await
        })
    }
}

impl types::Host for State {}

impl host::Host for State {
    fn log(&mut self, level: host::Level, msg: String) {
        let p = &self.plugin.name;
        let msg: String = msg.chars().take(4096).collect();
        match level {
            host::Level::Trace => tracing::trace!(target: "warren::plugin", plugin = %p, "{msg}"),
            host::Level::Debug => tracing::debug!(target: "warren::plugin", plugin = %p, "{msg}"),
            host::Level::Info => tracing::info!(target: "warren::plugin", plugin = %p, "{msg}"),
            host::Level::Warn => tracing::warn!(target: "warren::plugin", plugin = %p, "{msg}"),
            host::Level::Error => tracing::error!(target: "warren::plugin", plugin = %p, "{msg}"),
        }
    }

    fn counter(&mut self, name: String, labels: Vec<(String, String)>, n: u64) {
        record_counter(&self.plugin.name, &name, &labels, n);
    }

    fn gauge(&mut self, name: String, labels: Vec<(String, String)>, value: f64) {
        record_gauge(&self.plugin.name, &name, &labels, value);
    }

    fn secret(&mut self, name: String) -> Option<String> {
        self.plugin.secret(&name)
    }
}

impl PluginEnv {
    pub(crate) fn new(cfg: &PluginConfig, base_dir: &Path, state_dir: &Path) -> Self {
        let kv_file = cfg
            .capabilities
            .kv
            .then(|| state_dir.join("plugins").join(&cfg.name).join("kv.json"));
        Self {
            name: cfg.name.clone(),
            secrets: cfg.secrets.clone(),
            base_dir: base_dir.to_path_buf(),
            kv: kv_file.as_deref().map(shared_kv).unwrap_or_default(),
            kv_file,
        }
    }

    pub(crate) fn secret(&self, name: &str) -> Option<String> {
        let s = self.secrets.get(name)?;
        let v = match (&s.file, &s.env) {
            (Some(f), _) => {
                let p = if f.is_absolute() {
                    f.clone()
                } else {
                    self.base_dir.join(f)
                };
                std::fs::read_to_string(&p)
                    .map_err(|e| {
                        tracing::debug!(
                            target: "warren::plugin",
                            plugin = %self.name,
                            secret = %name,
                            path = %p.display(),
                            error = %e,
                            "plugin secret file read failed"
                        );
                        tracing::warn!(
                            target: "warren::plugin",
                            plugin = %self.name,
                            secret = %name,
                            kind = ?e.kind(),
                            "failed to load plugin secret"
                        );
                    })
                    .ok()?
            }
            (None, Some(e)) => std::env::var(e).ok()?,
            (None, None) => return None,
        };
        Some(v.trim_end().to_string())
    }

    // Failed reads must leave the cache uninitialized: the WIT read APIs cannot report
    // errors, but a later mutation must retry the load rather than overwrite unknown data.
    fn kv_load<'a>(
        &self,
        cache: &'a mut Option<BTreeMap<String, String>>,
    ) -> Result<&'a mut BTreeMap<String, String>, String> {
        if let Some(m) = cache {
            return Ok(m);
        }
        let path = self.kv_file.as_ref().ok_or("kv capability not enabled")?;
        let map = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| "invalid kv store")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("kv read failed: {}", e.kind())),
        };
        Ok(cache.insert(map))
    }

    pub(crate) fn kv_get(&self, key: &str) -> Option<String> {
        self.kv_load(&mut self.kv.lock().unwrap())
            .ok()?
            .get(key)
            .cloned()
    }

    pub(crate) fn kv_keys(&self, prefix: &str) -> Vec<String> {
        let mut g = self.kv.lock().unwrap();
        let Ok(m) = self.kv_load(&mut g) else {
            return vec![];
        };
        m.keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect()
    }

    pub(crate) fn kv_update(
        &self,
        f: impl FnOnce(&mut BTreeMap<String, String>),
    ) -> Result<(), String> {
        let Some(path) = &self.kv_file else {
            return Err("kv capability not enabled".into());
        };
        let mut g = self.kv.lock().unwrap();
        let m = self.kv_load(&mut g)?;
        let mut next = m.clone();
        f(&mut next);
        if next == *m {
            return Ok(());
        }
        let text = serde_json::to_vec(&next).map_err(|e| e.to_string())?;
        if text.len() > 16 << 20 {
            return Err("kv store exceeds 16 MiB".into());
        }
        // Persist atomically with private permissions before committing in memory so write
        // failures never diverge state and KV data is never exposed to other local users.
        let write = || -> std::io::Result<()> {
            use std::io::Write as _;
            static KV_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

            let dir = path.parent().unwrap();
            create_dir_private(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
            let seq = KV_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp = dir.join(format!(".kv.{}.{seq}.tmp", std::process::id()));
            let mut f = create_private_file(&tmp)?;
            if let Err(e) = f.write_all(&text).and_then(|_| f.sync_all()) {
                drop(f);
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
            drop(f);
            if let Err(e) = std::fs::rename(&tmp, path) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
            Ok(())
        };
        write().map_err(|e| {
            tracing::warn!(
                target: "warren::plugin",
                plugin = %self.name,
                path = %path.display(),
                error = %e,
                "plugin kv persistence failed"
            );
            format!("kv write failed: {}", e.kind())
        })?;
        *m = next;
        Ok(())
    }
}

impl kv::Host for State {
    fn get(&mut self, key: String) -> Option<String> {
        self.plugin.kv_get(&key)
    }
    fn set(&mut self, key: String, value: String) -> Result<(), String> {
        self.plugin.kv_update(|m| {
            m.insert(key, value);
        })
    }
    fn delete(&mut self, key: String) -> Result<(), String> {
        self.plugin.kv_update(|m| {
            m.remove(&key);
        })
    }
    fn keys(&mut self, prefix: String) -> Vec<String> {
        self.plugin.kv_keys(&prefix)
    }
}

fn linker() -> Result<Linker<State>> {
    let mut l = Linker::new(engine());
    wasmtime_wasi::p2::add_to_linker_async(&mut l)?;
    wasmtime_wasi_http::p2::add_only_http_to_linker_async(&mut l)?;
    bindings::RuleProvider::add_to_linker::<_, HasSelf<State>>(&mut l, |s| s)?;
    Ok(l)
}

fn create_dir_private(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Verify a plugin `.cwasm` cache directory is not a symlink and, on Unix, is owned by the
/// current effective UID and neither group- nor world-writable.
fn verify_cache_dir(dir: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("inspecting plugin cache dir {}", dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!("plugin cache dir {} is a symlink", dir.display());
    }
    if !meta.is_dir() {
        bail!("plugin cache dir {} is not a directory", dir.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            bail!(
                "plugin cache dir {} is owned by uid {} (expected {})",
                dir.display(),
                meta.uid(),
                euid
            );
        }
        if meta.mode() & 0o022 != 0 {
            bail!(
                "plugin cache dir {} is group/world-writable (mode {:04o})",
                dir.display(),
                meta.mode() & 0o7777
            );
        }
    }
    Ok(())
}

/// Verify a cached `.cwasm` file is a regular file (not a symlink) and, on Unix, is owned by
/// the current effective UID and neither group- nor world-writable.
fn verify_cache_file(file: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(file)
        .with_context(|| format!("inspecting plugin cache file {}", file.display()))?;
    if meta.file_type().is_symlink() {
        bail!("plugin cache file {} is a symlink", file.display());
    }
    if !meta.is_file() {
        bail!("plugin cache file {} is not a regular file", file.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            bail!(
                "plugin cache file {} is owned by uid {} (expected {})",
                file.display(),
                meta.uid(),
                euid
            );
        }
        if meta.mode() & 0o022 != 0 {
            bail!(
                "plugin cache file {} is group/world-writable (mode {:04o})",
                file.display(),
                meta.mode() & 0o7777
            );
        }
    }
    Ok(())
}

/// Safely attempt to deserialize a cached `.cwasm` artifact after validating directory and
/// file ownership, permissions, and symlink status. Returns `None` on missing, untrusted,
/// or incompatible cache entries so the caller falls back to fresh compilation.
fn try_deserialize_cached(e: &Engine, cache_dir: &Path, file: &Path) -> Option<Component> {
    match std::fs::symlink_metadata(file) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            tracing::warn!(
                "inspecting plugin module cache {} failed, recompiling: {err}",
                file.display()
            );
            return None;
        }
    }
    if let Err(err) = verify_cache_dir(cache_dir).and_then(|()| verify_cache_file(file)) {
        tracing::warn!(
            "refusing to deserialize untrusted plugin module cache {}, recompiling: {err:#}",
            file.display()
        );
        return None;
    }
    // SAFETY: both `cache_dir` and `file` were verified not to be symlinks and (on Unix) to be
    // owned by the current effective UID without group/world write permissions; the filename
    // binds the engine's precompile compatibility hash and the verified `.wasm` SHA-256.
    match unsafe { Component::deserialize_file(e, file) } {
        Ok(c) => Some(c),
        Err(err) => {
            tracing::warn!(
                "plugin module cache {} unusable, recompiling: {err:#}",
                file.display()
            );
            None
        }
    }
}

/// Compile (or load the precompiled artifact from `cache_dir`) a component.
/// When `WARREN_PLUGIN_CACHE_DIR` is set (used in test harnesses), precompiled `.cwasm`
/// artifacts are shared across processes and hard-linked into `cache_dir` so each plugin
/// is compiled once per test run while `cache_dir` still reflects the cached module.
fn load_component(bytes: &[u8], sha: &str, cache_dir: &Path) -> Result<Component> {
    let env_cache = std::env::var_os("WARREN_PLUGIN_CACHE_DIR").map(PathBuf::from);
    let active_dir = env_cache.as_deref().unwrap_or(cache_dir);
    load_component_in(bytes, sha, active_dir, cache_dir)
}

fn load_component_in(
    bytes: &[u8],
    sha: &str,
    active_dir: &Path,
    cache_dir: &Path,
) -> Result<Component> {
    let e = engine();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    e.precompile_compatibility_hash().hash(&mut h);
    let compat = h.finish();
    let name = format!("{sha}-{compat:016x}.cwasm");
    let file = active_dir.join(&name);
    let mirror = |src: &Path| {
        if active_dir != cache_dir {
            let dst = cache_dir.join(&name);
            if !dst.exists()
                && create_dir_private(cache_dir).is_ok()
                && verify_cache_dir(cache_dir).is_ok()
            {
                let _ = std::fs::hard_link(src, &dst).or_else(|_| {
                    static MIRROR_SEQ: AtomicU64 = AtomicU64::new(0);
                    let seq = MIRROR_SEQ.fetch_add(1, Ordering::Relaxed);
                    let tmp = cache_dir.join(format!(
                        ".{sha}-{compat:016x}.mirror.{}.{seq}.tmp",
                        std::process::id()
                    ));
                    let res = (|| -> std::io::Result<()> {
                        let data = std::fs::read(src)?;
                        let mut f = create_private_file(&tmp)?;
                        f.write_all(&data)?;
                        f.sync_all()?;
                        drop(f);
                        std::fs::rename(&tmp, &dst)
                    })();
                    if res.is_err() {
                        let _ = std::fs::remove_file(&tmp);
                    }
                    res
                });
            }
        }
    };
    if let Some(c) = try_deserialize_cached(e, active_dir, &file) {
        mirror(&file);
        return Ok(c);
    }
    let c = Component::new(e, bytes)
        .map_err(anyhow::Error::from)
        .context("compiling plugin component")?;
    let store = || -> Result<()> {
        static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        create_dir_private(active_dir)?;
        verify_cache_dir(active_dir)?;
        let serialized = c.serialize()?;
        let tmp = active_dir.join(format!(
            ".{sha}-{compat:016x}.{}.{seq}.tmp",
            std::process::id()
        ));
        let write_res = (|| -> std::io::Result<()> {
            let mut f = create_private_file(&tmp)?;
            f.write_all(&serialized)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, &file)
        })();
        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
        mirror(&file);
        Ok(())
    };
    if let Err(err) = store() {
        tracing::warn!(
            "writing plugin module cache {} failed: {err:#}",
            file.display()
        );
    }
    Ok(c)
}

/// A compiled, validated, initialized-once plugin ready for calls.
pub struct Instance {
    pub cfg: PluginConfig,
    pub sha256: String,
    pub path: PathBuf,
    pub schema: serde_json::Value,
    pre: bindings::RuleProviderPre<State>,
    env: Arc<PluginEnv>,
    allow: AllowList,
}

pub use warren_config::plugins::resolve_path;

/// A loaded plugin of either WIT version.
pub enum Loaded {
    /// `warren:plugin@0.1.0` rule-provider.
    V1(Box<Instance>),
    /// `warren:plugin@0.2.0` (hot hooks and/or rules).
    V2(Box<super::hot::HotPlugin>),
}

impl Loaded {
    pub fn cfg(&self) -> &PluginConfig {
        match self {
            Loaded::V1(i) => &i.cfg,
            Loaded::V2(h) => &h.cfg,
        }
    }
    pub fn sha256(&self) -> &str {
        match self {
            Loaded::V1(i) => &i.sha256,
            Loaded::V2(h) => &h.sha256,
        }
    }
    pub fn schema(&self) -> &serde_json::Value {
        match self {
            Loaded::V1(i) => &i.schema,
            Loaded::V2(h) => &h.schema,
        }
    }
    pub fn api(&self) -> &'static str {
        match self {
            Loaded::V1(_) => "0.1.0",
            Loaded::V2(_) => "0.2.0",
        }
    }
    /// Does this plugin have a background `rules` hook?
    pub fn has_rules(&self) -> bool {
        match self {
            Loaded::V1(_) => true,
            Loaded::V2(h) => h.exports.rules || h.exports.view_rules,
        }
    }
    pub async fn refresh(&self) -> Result<Vec<RewriteRule>> {
        match self {
            Loaded::V1(i) => i.refresh().await,
            Loaded::V2(h) => h.refresh().await,
        }
    }
    /// Any v0.2 plugin (background hooks: log, events, control).
    pub fn v2(&self) -> Option<&super::hot::HotPlugin> {
        match self {
            Loaded::V2(h) => Some(h),
            _ => None,
        }
    }
    /// v0.2 plugin with at least one hot (per-query) hook.
    pub fn hot(&self) -> Option<&super::hot::HotPlugin> {
        match self {
            Loaded::V2(h) if h.exports.hot() => Some(h),
            _ => None,
        }
    }
}

fn to_wit_query(q: &warren_observability::events::PluginQuery) -> super::hot::Query {
    super::hot::Query {
        name: q.name.clone(),
        qtype: q.qtype,
        client: q.client.clone(),
        group: q.group.clone(),
    }
}

fn to_wit_response(r: &warren_observability::events::PluginResponse) -> super::hot::Response {
    super::hot::Response {
        rcode: r.rcode,
        answers: r
            .answers
            .iter()
            .map(|a| super::hot::DnsRecord {
                name: a.name.clone(),
                rtype: a.rtype,
                ttl: a.ttl,
                data: a.data.clone(),
            })
            .collect(),
    }
}

fn from_wit_response(r: super::hot::Response) -> warren_observability::events::PluginResponse {
    warren_observability::events::PluginResponse {
        rcode: r.rcode,
        answers: r
            .answers
            .into_iter()
            .map(|a| warren_observability::events::PluginDnsRecord {
                name: a.name,
                rtype: a.rtype,
                ttl: a.ttl,
                data: a.data,
            })
            .collect(),
    }
}

impl warren_observability::events::HotPlugin for Loaded {
    fn name(&self) -> &str {
        &self.cfg().name
    }

    fn failure_policy(&self) -> warren_config::plugins::FailurePolicy {
        self.cfg().failure
    }

    fn has_post(&self) -> bool {
        self.hot().is_some_and(|h| h.exports.post)
    }

    fn filter<'a>(
        &'a self,
        q: &'a warren_observability::events::PluginQuery,
    ) -> futures::future::BoxFuture<
        'a,
        warren_observability::events::HotResult<warren_observability::events::FilterDecision>,
    > {
        use super::hot::{Hot, ex::request_filter::FilterAction as F};
        use warren_observability::events::{FilterDecision as D, HotResult};
        Box::pin(async move {
            let Some(h) = self.hot() else {
                return HotResult::Skipped;
            };
            let wq = to_wit_query(q);
            match h.filter(&wq).await {
                Hot::Skipped => HotResult::Skipped,
                Hot::Ok(F::Allow) => HotResult::Ok(D::Allow),
                Hot::Ok(F::Drop) => HotResult::Ok(D::Drop),
                Hot::Ok(F::Refuse) => HotResult::Ok(D::Refuse),
                Hot::Ok(F::Rcode(c)) => HotResult::Ok(D::Rcode(c)),
                Hot::Failed { error, policy } => HotResult::Failed { error, policy },
            }
        })
    }

    fn resolve<'a>(
        &'a self,
        q: &'a warren_observability::events::PluginQuery,
    ) -> futures::future::BoxFuture<
        'a,
        warren_observability::events::HotResult<warren_observability::events::ResolveDecision>,
    > {
        use super::hot::{Hot, ex::request_resolve::ResolveAction as R};
        use warren_observability::events::{HotResult, ResolveDecision as D};
        Box::pin(async move {
            let Some(h) = self.hot() else {
                return HotResult::Skipped;
            };
            let wq = to_wit_query(q);
            match h.resolve(&wq).await {
                Hot::Skipped => HotResult::Skipped,
                Hot::Ok(R::Pass) => HotResult::Ok(D::Pass),
                Hot::Ok(R::Answer(r)) => HotResult::Ok(D::Answer(from_wit_response(r))),
                Hot::Failed { error, policy } => HotResult::Failed { error, policy },
            }
        })
    }

    fn block<'a>(
        &'a self,
        q: &'a warren_observability::events::PluginQuery,
    ) -> futures::future::BoxFuture<
        'a,
        warren_observability::events::HotResult<warren_observability::events::BlockDecision>,
    > {
        use super::hot::{Hot, ex::request_block::BlockAction as B};
        use warren_observability::events::{BlockDecision as D, HotResult};
        Box::pin(async move {
            let Some(h) = self.hot() else {
                return HotResult::Skipped;
            };
            let wq = to_wit_query(q);
            match h.block(&wq).await {
                Hot::Skipped => HotResult::Skipped,
                Hot::Ok(B::Pass) => HotResult::Ok(D::Pass),
                Hot::Ok(B::Allow) => HotResult::Ok(D::Allow),
                Hot::Ok(B::Block) => HotResult::Ok(D::Block),
                Hot::Failed { error, policy } => HotResult::Failed { error, policy },
            }
        })
    }

    fn post<'a>(
        &'a self,
        q: &'a warren_observability::events::PluginQuery,
        r: &'a warren_observability::events::PluginResponse,
    ) -> futures::future::BoxFuture<
        'a,
        warren_observability::events::HotResult<
            Option<warren_observability::events::PluginResponse>,
        >,
    > {
        use super::hot::Hot;
        use warren_observability::events::HotResult;
        Box::pin(async move {
            let Some(h) = self.hot() else {
                return HotResult::Skipped;
            };
            let wq = to_wit_query(q);
            let wr = to_wit_response(r);
            match h.post(&wq, &wr).await {
                Hot::Skipped => HotResult::Skipped,
                Hot::Ok(opt) => HotResult::Ok(opt.map(from_wit_response)),
                Hot::Failed { error, policy } => HotResult::Failed { error, policy },
            }
        })
    }
}

impl Loaded {}

/// Read + verify the file, compile, then load as v0.1 or v0.2 by inspecting its exports.
pub async fn load_any(
    cfg: &PluginConfig,
    base_dir: &Path,
    state_dir: &Path,
    services: Option<Arc<dyn super::hot::HostServices>>,
    caller: Option<Arc<dyn super::hot::PluginCaller>>,
) -> Result<Loaded> {
    let path = cfg.module_path(base_dir, state_dir);
    if let (Some(src), Some(sha)) = (&cfg.source, &cfg.sha256)
        && !path.exists()
    {
        super::oci::pull(src, Some(sha), state_dir)
            .await
            .with_context(|| format!("pulling {src}"))?;
    }
    let bytes = tokio::fs::read(&path)
        .await
        .with_context(|| format!("reading {}", path.display()))?;
    let sha = hex::encode(Sha256::digest(&bytes));
    if let Some(want) = &cfg.sha256
        && !want.eq_ignore_ascii_case(&sha)
    {
        bail!(
            "sha256 mismatch for {}: expected {want}, got {sha}",
            path.display()
        );
    }
    let cache_dir = state_dir.join("plugins").join(".modules");
    let sha2 = sha.clone();
    let component =
        tokio::task::spawn_blocking(move || load_component(&bytes, &sha2, &cache_dir)).await??;
    if super::hot::is_v2(&component) {
        return Ok(Loaded::V2(Box::new(
            super::hot::load(cfg, &component, sha, base_dir, state_dir, services, caller).await?,
        )));
    }
    Ok(Loaded::V1(Box::new(
        load_v1(cfg, component, sha, path, base_dir, state_dir).await?,
    )))
}

/// What `POST /plugins/inspect` reports about a module (loaded offline, nothing granted).
#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
pub struct Inspection {
    pub sha256: String,
    pub size: u64,
    /// WIT package version (`0.1.0` / `0.2.0`).
    pub api: String,
    /// Hooks the component implements (`rules.refresh`, `request.filter`, ...).
    pub exports: Vec<String>,
    /// Any per-query hook (request.*, response.post): runs on the DNS hot path.
    pub hot: bool,
    /// Host interfaces the component imports (`warren:plugin/kv@0.2.0`, `wasi:http/...`): what it
    /// could use if granted. Capabilities still gate every call.
    pub imports: Vec<String>,
    pub config_schema: serde_json::Value,
}

/// Compile and inspect a module without granting anything: no network, no secrets, no kv,
/// `init` never runs (it would need config and capabilities). `sandbox` is a throwaway dir.
pub async fn inspect(bytes: Vec<u8>, sandbox: &Path) -> Result<Inspection> {
    if !bytes.starts_with(b"\0asm") {
        bail!("not a wasm module");
    }
    let sha = hex::encode(Sha256::digest(&bytes));
    let size = bytes.len() as u64;
    // Not cached in production: unreviewed modules never write into the real state dir's compile
    // cache. Tests may opt into a shared throwaway cache via `WARREN_PLUGIN_CACHE_DIR`.
    let sha_c = sha.clone();
    let component = tokio::task::spawn_blocking(move || {
        if let Some(dir) = std::env::var_os("WARREN_PLUGIN_CACHE_DIR").map(PathBuf::from) {
            return load_component(&bytes, &sha_c, &dir);
        }
        Component::new(engine(), &bytes)
            .map_err(anyhow::Error::from)
            .context("compiling plugin component")
    })
    .await??;
    let imports: Vec<String> = component
        .component_type()
        .imports(engine())
        .map(|(n, _)| n.to_string())
        .collect();
    if super::hot::is_v2(&component) {
        let (ex, schema) = super::hot::inspect(&component, sandbox).await?;
        return Ok(Inspection {
            sha256: sha,
            size,
            api: "0.2.0".into(),
            exports: ex.names().iter().map(|s| s.to_string()).collect(),
            hot: ex.hot(),
            imports,
            config_schema: schema,
        });
    }
    let cfg: PluginConfig = serde_json::from_value(
        serde_json::json!({"name": "inspect", "path": "inspect.wasm", "hooks": {"rules": {}}}),
    )?;
    let pre = bindings::RuleProviderPre::new(
        linker()?
            .instantiate_pre(&component)
            .map_err(|e| anyhow!("linking plugin: {e:#}"))?,
    )?;
    let inst = Instance {
        cfg: cfg.clone(),
        sha256: sha.clone(),
        path: PathBuf::new(),
        schema: serde_json::Value::Null,
        pre,
        env: Arc::new(PluginEnv::new(&cfg, sandbox, sandbox)),
        allow: AllowList::from_caps(&cfg.capabilities),
    };
    let text = inst
        .call(|p, s| Box::pin(async move { p.call_config_schema(s).await }))
        .await
        .context("config-schema")?;
    let schema = serde_json::from_str(&text).context("plugin config-schema is not JSON")?;
    Ok(Inspection {
        sha256: sha,
        size,
        api: "0.1.0".into(),
        exports: vec![super::hot::RULES.into()],
        hot: false,
        imports,
        config_schema: schema,
    })
}

async fn load_v1(
    cfg: &PluginConfig,
    component: Component,
    sha: String,
    path: PathBuf,
    base_dir: &Path,
    state_dir: &Path,
) -> Result<Instance> {
    if cfg.hooks.rules.is_none() {
        bail!("v0.1 rule-provider plugins need `hooks.rules`");
    }
    let pre = bindings::RuleProviderPre::new(linker()?.instantiate_pre(&component)?)?;
    let env = Arc::new(PluginEnv::new(cfg, base_dir, state_dir));
    let mut inst = Instance {
        cfg: cfg.clone(),
        sha256: sha,
        path,
        schema: serde_json::Value::Null,
        pre,
        env,
        allow: AllowList::from_caps(&cfg.capabilities),
    };
    let schema_text = inst
        .call(|p, s| Box::pin(async move { p.call_config_schema(s).await }))
        .await
        .context("config-schema")?;
    let schema: serde_json::Value =
        serde_json::from_str(&schema_text).context("plugin config-schema is not JSON")?;
    validate_config(&schema, &cfg.config)?;
    inst.schema = schema;
    // Probe init once so bad config / bad-init fail the load (and keep the old instance).
    inst.init_store().await?;
    Ok(inst)
}

type CallFut<'a, T> = std::pin::Pin<Box<dyn Future<Output = wasmtime::Result<T>> + Send + 'a>>;

impl Instance {
    fn new_store(&self) -> Result<Store<State>> {
        let mut wasi = wasmtime_wasi::WasiCtxBuilder::new();
        wasi.allow_tcp(false)
            .allow_udp(false)
            .allow_ip_name_lookup(false);
        let state = State {
            wasi: wasi.build(),
            http: WasiHttpCtx::new(),
            table: ResourceTable::new(),
            hooks: self.allow.fresh(),
            limits: StoreLimitsBuilder::new()
                .memory_size((self.cfg.limits.memory_mb as usize) << 20)
                .instances(64)
                .tables(MAX_WASM_TABLES)
                .table_elements(MAX_WASM_TABLE_ELEMENTS)
                .trap_on_grow_failure(true)
                .build(),
            plugin: self.env.clone(),
        };
        let mut store = Store::new(engine(), state);
        store.limiter(|s| &mut s.limits);
        store.set_fuel(self.cfg.limits.fuel.unwrap_or(DEFAULT_BG_FUEL))?;
        let ticks = self
            .cfg
            .limits
            .bg_timeout_ms
            .div_ceil(TICK.as_millis() as u64)
            .max(1);
        store.set_epoch_deadline(ticks);
        store.epoch_deadline_trap();
        Ok(store)
    }

    /// Instantiate in a fresh store and run `f`, bounded by `bg_timeout_ms`.
    async fn call<T: Send + 'static>(
        &self,
        f: impl for<'a> FnOnce(&'a bindings::RuleProvider, &'a mut Store<State>) -> CallFut<'a, T>
        + Send,
    ) -> Result<T> {
        let mut store = self.new_store()?;
        let denied = store.data().hooks.denied.clone();
        let timeout = Duration::from_millis(self.cfg.limits.bg_timeout_ms);
        let fut = async {
            let p = self.pre.instantiate_async(&mut store).await?;
            f(&p, &mut store).await
        };
        let r = match tokio::time::timeout(timeout, fut).await {
            Ok(r) => r.map_err(|e| self.explain_trap(e)),
            Err(_) => Err(anyhow!(
                "timed out after {} ms",
                self.cfg.limits.bg_timeout_ms
            )),
        };
        let denied = std::mem::take(&mut *denied.lock().unwrap());
        match r {
            Err(e) if !denied.is_empty() => Err(e.context(format!(
                "http request denied (not in allow_http): {}",
                denied.join(", ")
            ))),
            r => r,
        }
    }

    fn explain_trap(&self, e: wasmtime::Error) -> anyhow::Error {
        match e.downcast_ref::<wasmtime::Trap>() {
            Some(wasmtime::Trap::OutOfFuel) => {
                anyhow!("out of fuel (limits.fuel = {:?})", self.cfg.limits.fuel)
            }
            Some(wasmtime::Trap::Interrupt) => {
                anyhow!("timed out after {} ms (cpu)", self.cfg.limits.bg_timeout_ms)
            }
            _ => anyhow!("{e:#}"),
        }
    }

    async fn init_store(&self) -> Result<()> {
        let cfg = serde_json::to_string(&self.cfg.config)?;
        self.call(move |p, s| {
            Box::pin(async move {
                p.call_init(s, &cfg)
                    .await?
                    .map_err(|e| wasmtime::Error::msg(format!("init failed: {e}")))
            })
        })
        .await
    }

    /// `init` + `refresh` in a fresh instance; returns validated rules.
    pub async fn refresh(&self) -> Result<Vec<RewriteRule>> {
        let cfg = serde_json::to_string(&self.cfg.config)?;
        // Guest `Err`s become call errors so `call` can attach denial context.
        let raw = self
            .call(move |p, s| {
                Box::pin(async move {
                    if let Err(e) = p.call_init(&mut *s, &cfg).await? {
                        return Err(wasmtime::Error::msg(format!("init failed: {e}")));
                    }
                    p.call_refresh(&mut *s).await?.map_err(wasmtime::Error::msg)
                })
            })
            .await?;
        convert(raw)
    }
}

fn convert(raw: Vec<types::Rule>) -> Result<Vec<RewriteRule>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_matching() {
        let a = AllowList::new(Arc::new(vec![
            "api.example.com".into(),
            "127.0.0.1:8080".into(),
            "[::1]:8443".into(),
            "fe80::1".into(),
            "secure.example.com:443".into(),
            "plain.example.com:80".into(),
        ]));
        assert!(a.allows(&"https://api.example.com/v1".parse().unwrap()));
        assert!(
            a.allows(&"http://API.example.com:9000/x".parse().unwrap()),
            "bare host allows any port"
        );
        assert!(a.allows(&"http://127.0.0.1:8080/".parse().unwrap()));
        assert!(!a.allows(&"http://127.0.0.1:8081/".parse().unwrap()));
        assert!(!a.allows(&"https://evil.example.com/".parse().unwrap()));
        assert!(!a.allows(&"https://api.example.com.evil.net/".parse().unwrap()));
        // IPv6 host:port and bare IPv6.
        assert!(a.allows(&"https://[::1]:8443/api".parse().unwrap()));
        assert!(!a.allows(&"https://[::1]:8444/api".parse().unwrap()));
        assert!(!a.allows(&"https://[::1]/api".parse().unwrap()));
        assert!(a.allows(&"https://[fe80::1]/api".parse().unwrap()));
        assert!(a.allows(&"https://[fe80::1]:9443/api".parse().unwrap()));
        // Explicit default ports match implicit scheme ports and reject mismatched schemes.
        assert!(a.allows(&"https://secure.example.com/".parse().unwrap()));
        assert!(a.allows(&"https://secure.example.com:443/".parse().unwrap()));
        assert!(!a.allows(&"http://secure.example.com/".parse().unwrap()));
        assert!(!a.allows(&"https://secure.example.com:8443/".parse().unwrap()));
        assert!(a.allows(&"http://plain.example.com/".parse().unwrap()));
        assert!(a.allows(&"http://plain.example.com:80/".parse().unwrap()));
        assert!(!a.allows(&"https://plain.example.com/".parse().unwrap()));
    }

    #[test]
    fn kv_update_refuses_bad_storage_and_retries_after_repair() {
        let dir = std::env::temp_dir().join(format!("warren-kv-load-{}", std::process::id()));
        let cfg = serde_json::from_value(serde_json::json!({
            "name":"kvtest", "path":"guest.wasm", "capabilities":{"kv":true}
        }))
        .unwrap();
        let env = PluginEnv::new(&cfg, &dir, &dir);
        let path = env.kv_file.as_ref().unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let put = || {
            env.kv_update(|m| {
                m.insert("new".into(), "2".into());
            })
        };
        for bad in [b"{broken".as_slice(), b"\xff"] {
            std::fs::write(path, bad).unwrap();
            assert_eq!(env.kv_get("old"), None);
            assert!(put().is_err());
            assert_eq!(std::fs::read(path).unwrap(), bad);
        }
        std::fs::remove_file(path).unwrap();
        std::fs::create_dir(path).unwrap();
        assert!(env.kv_update(|m| m.clear()).is_err());
        std::fs::remove_dir(path).unwrap();
        std::fs::write(path, br#"{"old":"1"}"#).unwrap();
        put().unwrap();
        drop(env);
        let fresh = PluginEnv::new(&cfg, &dir, &dir);
        assert_eq!(fresh.kv_keys(""), ["new", "old"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn kv_update_keeps_memory_unchanged_on_write_error() {
        let dir = std::env::temp_dir().join(format!(
            "warren-kv-err-{}-{}",
            std::process::id(),
            super::super::bg::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("not-a-dir");
        let env = PluginEnv {
            name: "kvtest".into(),
            secrets: Default::default(),
            base_dir: dir.clone(),
            kv_file: Some(blocker.join("kv.json")),
            kv: Default::default(),
        };
        // Finish the initial read first so this exercises a write failure, not a read failure.
        assert_eq!(env.kv_get("k"), None);
        std::fs::write(&blocker, b"x").unwrap();
        let err = env.kv_update(|m| {
            m.insert("k".into(), "v".into());
        });
        assert!(err.is_err());
        assert_eq!(env.kv_get("k"), None, "failed write must not mutate memory");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metrics_deduplicate_labels_and_remove_by_plugin() {
        let s = series(
            "_total",
            "p_dedup",
            "hits",
            &[("a-b".into(), "1".into()), ("a_b".into(), "2".into())],
        );
        assert_eq!(s, "warren_plugin_hits_total{plugin=\"p_dedup\",a_b=\"2\"}");
        record_counter("p_rm_a", "cnt", &[], 1);
        record_gauge("p_rm_a", "g", &[], 2.0);
        record_counter("p_rm_b", "cnt", &[], 3);
        remove_metrics("p_rm_a");
        let mut out = String::new();
        render_metrics(&mut out);
        assert!(!out.contains("plugin=\"p_rm_a\""), "{out}");
        assert!(out.contains("plugin=\"p_rm_b\""), "{out}");
        remove_metrics("p_rm_b");
    }

    #[test]
    fn tls_mode_for_matches_host_port_ipv6_and_pin_precedence() {
        use super::super::config::CapabilitiesConfig;
        use super::super::tls_pin::TlsMode;

        let pin_a = "aa".repeat(32);
        let pin_b = "bb".repeat(32);
        let mut caps = CapabilitiesConfig {
            insecure_tls: vec!["db.internal".into(), "[::1]:5432".into()],
            ..Default::default()
        };
        caps.tls_pins
            .insert("db.internal:5432".into(), pin_a.to_uppercase());
        caps.tls_pins.insert("pinned.local.".into(), pin_b.clone());

        let al = AllowList::from_caps(&caps);
        assert_eq!(
            al.tls_mode_for("DB.INTERNAL.", 5432),
            Some(TlsMode::Pin(pin_a))
        );
        assert_eq!(
            al.tls_mode_for("db.internal", 5433),
            Some(TlsMode::Insecure)
        );
        assert_eq!(al.tls_mode_for("[::1]", 5432), Some(TlsMode::Insecure));
        assert_eq!(al.tls_mode_for("::1", 5432), Some(TlsMode::Insecure));
        assert_eq!(al.tls_mode_for("::1", 5433), None);
        assert_eq!(
            al.tls_mode_for("pinned.local", 5432),
            Some(TlsMode::Pin(pin_b))
        );
        assert_eq!(al.tls_mode_for("other.local", 5432), None);
    }

    #[cfg(unix)]
    #[test]
    fn cwasm_cache_rejects_world_writable_file_dir_and_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // Minimal valid empty WebAssembly component binary (magic + version 0x000d + layer 0x0001).
        const EMPTY_COMPONENT: &[u8] = b"\0asm\x0d\x00\x01\x00";

        let root = std::env::temp_dir().join(format!(
            "warren-cwasm-sec-{}-{}",
            std::process::id(),
            super::super::bg::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let cache_dir = root.join("modules");
        let sha = hex::encode(Sha256::digest(EMPTY_COMPONENT));

        // 1. Fresh compile creates 0o700 dir and 0o600 .cwasm file.
        let _ = load_component_in(EMPTY_COMPONENT, &sha, &cache_dir, &cache_dir).unwrap();
        let dir_mode = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "new cache dir must be 0o700");

        let mut h = std::collections::hash_map::DefaultHasher::new();
        engine().precompile_compatibility_hash().hash(&mut h);
        let cwasm_path = cache_dir.join(format!("{sha}-{:016x}.cwasm", h.finish()));
        let file_mode = std::fs::metadata(&cwasm_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "new .cwasm file must be 0o600");

        // Trusted dir + file deserializes cleanly.
        assert!(try_deserialize_cached(engine(), &cache_dir, &cwasm_path).is_some());

        // 2. World-writable .cwasm file is refused rather than deserialized.
        std::fs::set_permissions(&cwasm_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            try_deserialize_cached(engine(), &cache_dir, &cwasm_path).is_none(),
            "world-writable .cwasm must be rejected"
        );
        // Group-writable .cwasm file is also refused.
        std::fs::set_permissions(&cwasm_path, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert!(
            try_deserialize_cached(engine(), &cache_dir, &cwasm_path).is_none(),
            "group-writable .cwasm must be rejected"
        );

        // Fallback load_component_in recompiles fresh and atomically replaces with 0o600.
        let _ = load_component_in(EMPTY_COMPONENT, &sha, &cache_dir, &cache_dir).unwrap();
        let replaced_mode = std::fs::metadata(&cwasm_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(replaced_mode, 0o600);

        // 3. Symlink at .cwasm path is refused.
        let real_copy = root.join("real.cwasm");
        std::fs::rename(&cwasm_path, &real_copy).unwrap();
        symlink(&real_copy, &cwasm_path).unwrap();
        assert!(
            try_deserialize_cached(engine(), &cache_dir, &cwasm_path).is_none(),
            "symlink .cwasm must be rejected"
        );
        std::fs::remove_file(&cwasm_path).unwrap();
        std::fs::rename(&real_copy, &cwasm_path).unwrap();

        // 4. World-writable cache dir is refused for both deserialize and write.
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            try_deserialize_cached(engine(), &cache_dir, &cwasm_path).is_none(),
            "world-writable cache dir must prevent deserialization"
        );
        std::fs::remove_file(&cwasm_path).unwrap();
        let _ = load_component_in(EMPTY_COMPONENT, &sha, &cache_dir, &cache_dir).unwrap();
        assert!(
            !cwasm_path.exists(),
            "must refuse to write .cwasm into world-writable dir"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn forbidden_resolved_ips_are_rejected_and_public_ips_allowed() {
        for bad in [
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "0.0.0.0",
            "0.1.2.3",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(
                is_forbidden_resolved_ip(ip),
                "expected {bad} to be rejected as forbidden resolved IP"
            );
        }

        for good in [
            "93.184.216.34",
            "1.1.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
        ] {
            let ip: IpAddr = good.parse().unwrap();
            assert!(
                !is_forbidden_resolved_ip(ip),
                "expected public IP {good} to be allowed"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn kv_update_creates_private_dir_and_file_modes() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "warren-kv-perms-{}-{}",
            std::process::id(),
            super::super::bg::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let kv_dir = root.join("plugins").join("kvperm");
        let kv_file = kv_dir.join("kv.json");
        let env = PluginEnv {
            name: "kvperm".into(),
            secrets: Default::default(),
            base_dir: root.clone(),
            kv_file: Some(kv_file.clone()),
            kv: Default::default(),
        };
        env.kv_update(|m| {
            m.insert("token".into(), "secret".into());
        })
        .unwrap();
        assert_eq!(
            std::fs::metadata(&kv_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&kv_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
