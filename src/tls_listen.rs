//! Encrypted client-facing DNS: DNS-over-TLS (RFC 7858), DNS-over-HTTPS (RFC 8484, HTTP/1.1 + HTTP/2)
//! and DNS-over-QUIC (RFC 9250).
//!
//! Certificates come from PEM files (polled for changes and hot swapped) or from ACME DNS-01 via
//! Cloudflare ([`crate::tls_listen::acme`]), stored under `state_dir/acme` and renewed
//! `renew_before_days` before expiry. All listeners share one [`CertStore`], so a new certificate
//! applies to the next handshake without rebinding. The client IP handed to the pipeline (ACL,
//! blocking group) is the transport peer address. Listeners are bound at start; changing
//! `server.tls` needs a restart.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwapOption;
use ipnet::IpNet;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::metrics::Transport;
use crate::pipeline::Resolver;

pub mod acme;

/// `server.tls`: encrypted listeners and their certificate source.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// DNS-over-TLS listen addresses, e.g. `["0.0.0.0:853"]`.
    #[serde(default)]
    pub dot_listen: Vec<SocketAddr>,
    /// DNS-over-HTTPS listen addresses (HTTP/1.1 and HTTP/2 over TLS), e.g. `["0.0.0.0:443"]`.
    #[serde(default)]
    pub doh_listen: Vec<SocketAddr>,
    /// DoH request path (GET `?dns=` and POST `application/dns-message`).
    #[serde(default = "default_doh_path")]
    pub doh_path: String,
    /// DNS-over-QUIC listen addresses (UDP), e.g. `["0.0.0.0:853"]`. Optional.
    #[serde(default)]
    pub doq_listen: Vec<SocketAddr>,
    /// PEM certificate chain. Polled every 10 s, swapped in on change. Exclusive with `acme`.
    #[serde(default)]
    pub cert_file: Option<PathBuf>,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1). Required with `cert_file`.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Obtain and renew the certificate via ACME DNS-01 with Cloudflare. Exclusive with `cert_file`.
    #[serde(default)]
    pub acme: Option<acme::AcmeConfig>,
    /// Extra per-listener ACL for the encrypted listeners. Clients outside these networks are
    /// dropped before the pipeline (which still applies the global `acl.allow`). Empty = global ACL only.
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub acl: Vec<IpNet>,
}

fn default_doh_path() -> String {
    "/dns-query".into()
}

impl TlsConfig {
    pub fn validate(&self) -> Result<()> {
        match (&self.cert_file, &self.key_file, &self.acme) {
            (Some(_), Some(_), None) | (None, None, Some(_)) => {}
            (None, None, None) => bail!("set `cert_file` + `key_file` or `acme`"),
            (Some(_), None, _) | (None, Some(_), _) => {
                bail!("`cert_file` and `key_file` go together")
            }
            (Some(_), Some(_), Some(_)) => bail!("`cert_file` and `acme` are mutually exclusive"),
        }
        if !self.doh_path.starts_with('/') {
            bail!("`doh_path` must start with `/`");
        }
        if let Some(a) = &self.acme {
            a.validate()?;
        }
        Ok(())
    }

    fn allows(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            c => c,
        };
        self.acl.is_empty() || self.acl.iter().any(|n| n.contains(&ip))
    }
}

/// Bound encrypted listener addresses (useful with port 0).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Bound {
    pub dot: Vec<SocketAddr>,
    pub doh: Vec<SocketAddr>,
    pub doq: Vec<SocketAddr>,
}

/// Current certificate, swapped atomically on reload/renewal.
#[derive(Debug, Default)]
pub struct CertStore(ArcSwapOption<CertifiedKey>);

impl ResolvesServerCert for CertStore {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.load_full()
    }
}

impl CertStore {
    /// Parse and install a PEM chain + key.
    pub fn install_pem(&self, cert_pem: &[u8], key_pem: &[u8]) -> Result<()> {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<_, _>>()
            .context("parsing certificate PEM")?;
        if chain.is_empty() {
            bail!("no certificate in PEM");
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem).context("parsing private key PEM")?;
        let ck = CertifiedKey::from_der(chain, key, &rustls::crypto::ring::default_provider())
            .context("loading key pair")?;
        self.0.store(Some(Arc::new(ck)));
        Ok(())
    }

    pub fn is_loaded(&self) -> bool {
        self.0.load().is_some()
    }

    /// `notAfter` of the current leaf certificate.
    pub fn not_after(&self) -> Option<SystemTime> {
        let ck = self.0.load_full()?;
        leaf_not_after(ck.cert.first()?.as_ref())
    }
}

/// `notAfter` of a DER certificate.
pub fn leaf_not_after(der: &[u8]) -> Option<SystemTime> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    let ts = c.validity().not_after.timestamp();
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(u64::try_from(ts).ok()?))
}

/// `notAfter` of the first certificate in a PEM file.
pub fn pem_not_after(pem: &[u8]) -> Option<SystemTime> {
    let der = CertificateDer::pem_slice_iter(pem).next()?.ok()?;
    leaf_not_after(der.as_ref())
}

fn server_config(
    store: Arc<CertStore>,
    alpn: &[&[u8]],
    tls13_only: bool,
) -> Result<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ServerConfig::builder_with_provider(provider);
    let b = if tls13_only {
        b.with_protocol_versions(&[&rustls::version::TLS13])?
    } else {
        b.with_safe_default_protocol_versions()?
    };
    let mut c = b.with_no_client_auth().with_cert_resolver(store);
    c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(c)
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Poll `cert`/`key` mtimes and reinstall on change (a bad pair keeps the previous certificate).
async fn watch_files(
    store: Arc<CertStore>,
    cert: PathBuf,
    key: PathBuf,
    every: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let mut seen = (mtime(&cert), mtime(&key));
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(every) => {}
        }
        let now = (mtime(&cert), mtime(&key));
        if now == seen {
            continue;
        }
        seen = now;
        match load_files(&store, &cert, &key) {
            Ok(()) => tracing::info!("tls certificate reloaded from {}", cert.display()),
            Err(e) => tracing::warn!("tls certificate reload failed, keeping previous: {e:#}"),
        }
    }
}

fn load_files(store: &CertStore, cert: &Path, key: &Path) -> Result<()> {
    let c = std::fs::read(cert).with_context(|| format!("reading {}", cert.display()))?;
    let k = std::fs::read(key).with_context(|| format!("reading {}", key.display()))?;
    store.install_pem(&c, &k)
}

/// Bind all configured encrypted listeners and spawn them (plus the cert watcher / ACME renewer) on `tasks`.
pub async fn start(
    cfg: &TlsConfig,
    resolver: Resolver,
    state_dir: &Path,
    tasks: &mut JoinSet<()>,
    stop: watch::Receiver<bool>,
) -> Result<(Bound, Arc<CertStore>)> {
    let store = Arc::new(CertStore::default());
    if let (Some(c), Some(k)) = (&cfg.cert_file, &cfg.key_file) {
        load_files(&store, c, k)?;
        tasks.spawn(watch_files(
            store.clone(),
            c.clone(),
            k.clone(),
            Duration::from_secs(10),
            stop.clone(),
        ));
    }
    if let Some(a) = &cfg.acme {
        let dir = state_dir.join("acme");
        match acme::load_existing(&store, &dir) {
            Ok(true) => tracing::info!("acme: loaded stored certificate"),
            Ok(false) => tracing::info!("acme: no stored certificate yet, ordering one"),
            Err(e) => tracing::warn!("acme: stored certificate unusable: {e:#}"),
        }
        tasks.spawn(acme::renewer(a.clone(), dir, store.clone(), stop.clone()));
    }
    let cfg = Arc::new(cfg.clone());
    let mut bound = Bound::default();
    if !cfg.dot_listen.is_empty() {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(
            store.clone(),
            &[b"dot"],
            false,
        )?));
        for a in &cfg.dot_listen {
            let l = TcpListener::bind(a)
                .await
                .with_context(|| format!("binding dot {a}"))?;
            let local = l.local_addr()?;
            tracing::info!("dot listening on {local}");
            bound.dot.push(local);
            tasks.spawn(serve_dot(
                l,
                acceptor.clone(),
                resolver.clone(),
                cfg.clone(),
                stop.clone(),
            ));
        }
    }
    if !cfg.doh_listen.is_empty() {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(
            store.clone(),
            &[b"h2", b"http/1.1"],
            false,
        )?));
        for a in &cfg.doh_listen {
            let l = TcpListener::bind(a)
                .await
                .with_context(|| format!("binding doh {a}"))?;
            let local = l.local_addr()?;
            tracing::info!("doh listening on https://{local}{}", cfg.doh_path);
            bound.doh.push(local);
            tasks.spawn(serve_doh(
                l,
                acceptor.clone(),
                resolver.clone(),
                cfg.clone(),
                stop.clone(),
            ));
        }
    }
    if !cfg.doq_listen.is_empty() {
        let tls = server_config(store.clone(), &[b"doq"], true)?;
        let quic =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).context("doq tls config")?;
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quic));
        let mut tc = quinn::TransportConfig::default();
        tc.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        sc.transport_config(Arc::new(tc));
        for a in &cfg.doq_listen {
            let ep = quinn::Endpoint::server(sc.clone(), *a)
                .with_context(|| format!("binding doq {a}"))?;
            let local = ep.local_addr()?;
            tracing::info!("doq listening on {local}");
            bound.doq.push(local);
            tasks.spawn(serve_doq(ep, resolver.clone(), cfg.clone(), stop.clone()));
        }
    }
    Ok((bound, store))
}

async fn serve_dot(
    l: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    resolver: Resolver,
    cfg: Arc<TlsConfig>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((tcp, peer)) = r else { continue };
                if !cfg.allows(peer.ip()) {
                    continue;
                }
                crate::api::onboarding::seen(peer.ip(), Transport::Dot);
                let (acceptor, resolver) = (acceptor.clone(), resolver.clone());
                tokio::spawn(async move {
                    let Ok(Ok(mut s)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await else { return };
                    loop {
                        // RFC 7858 idle timeout: close after 30 s without a query.
                        let Ok(Ok(len)) = tokio::time::timeout(Duration::from_secs(30), s.read_u16()).await else { break };
                        let mut buf = vec![0u8; len as usize];
                        if s.read_exact(&mut buf).await.is_err() {
                            break;
                        }
                        crate::metrics::global().transport(Transport::Dot);
                        let resp = if resolver.ratelimit().enabled() { resolver.handle_bytes_limited(peer.ip(), &buf, true).await } else { resolver.handle_bytes(peer.ip(), &buf).await };
                        let Some(resp) = resp else { break };
                        let mut out = (resp.len() as u16).to_be_bytes().to_vec();
                        out.extend_from_slice(&resp);
                        if s.write_all(&out).await.is_err() || s.flush().await.is_err() {
                            break;
                        }
                    }
                    let _ = s.shutdown().await;
                });
            }
        }
    }
}

/// Smallest TTL in a wire response (for DoH `Cache-Control`), 0 if none.
fn min_ttl(resp: &[u8]) -> u32 {
    hickory_proto::op::Message::from_vec(resp)
        .ok()
        .and_then(|m| {
            m.answers
                .iter()
                .chain(m.authorities.iter())
                .map(|r| r.ttl)
                .min()
        })
        .unwrap_or(0)
}

type DohBody = http_body_util::Full<bytes::Bytes>;

fn doh_resp(
    status: http::StatusCode,
    ctype: &str,
    body: Vec<u8>,
    ttl: Option<u32>,
) -> hyper::Response<DohBody> {
    let mut b = hyper::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, ctype);
    if let Some(t) = ttl {
        b = b.header(http::header::CACHE_CONTROL, format!("max-age={t}"));
    }
    b.body(http_body_util::Full::new(bytes::Bytes::from(body)))
        .expect("valid response")
}

/// RFC 8484 request handling: GET `?dns=<base64url>` or POST `application/dns-message`.
async fn doh_handle(
    req: hyper::Request<hyper::body::Incoming>,
    peer: IpAddr,
    resolver: Resolver,
    path: Arc<str>,
) -> hyper::Response<DohBody> {
    use base64::Engine;
    use http_body_util::BodyExt;
    const MAX: usize = 65535;
    let bad = |m: &str| {
        doh_resp(
            http::StatusCode::BAD_REQUEST,
            "text/plain",
            m.as_bytes().to_vec(),
            None,
        )
    };
    if req.uri().path() != &*path {
        return doh_resp(
            http::StatusCode::NOT_FOUND,
            "text/plain",
            b"not found".to_vec(),
            None,
        );
    }
    let query = match *req.method() {
        http::Method::GET => {
            let Some(q) = req
                .uri()
                .query()
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("dns=")))
            else {
                return bad("missing dns parameter");
            };
            match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(q.trim_end_matches('=')) {
                Ok(b) if b.len() <= MAX => b,
                _ => return bad("bad dns parameter"),
            }
        }
        http::Method::POST => {
            let ct = req
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !ct.starts_with("application/dns-message") {
                return doh_resp(
                    http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "text/plain",
                    b"expected application/dns-message".to_vec(),
                    None,
                );
            }
            let limited = http_body_util::Limited::new(req.into_body(), MAX);
            match limited.collect().await {
                Ok(b) => b.to_bytes().to_vec(),
                Err(_) => {
                    return doh_resp(
                        http::StatusCode::PAYLOAD_TOO_LARGE,
                        "text/plain",
                        b"too large".to_vec(),
                        None,
                    );
                }
            }
        }
        _ => {
            return doh_resp(
                http::StatusCode::METHOD_NOT_ALLOWED,
                "text/plain",
                b"GET or POST".to_vec(),
                None,
            );
        }
    };
    crate::metrics::global().transport(Transport::Doh);
    let resp = if resolver.ratelimit().enabled() {
        resolver.handle_bytes_limited(peer, &query, true).await
    } else {
        resolver.handle_bytes(peer, &query).await
    };
    match resp {
        Some(resp) => {
            let ttl = min_ttl(&resp);
            doh_resp(
                http::StatusCode::OK,
                "application/dns-message",
                resp,
                Some(ttl),
            )
        }
        // Dropped by ACL / malformed: DoH has no silent drop, answer 400/403.
        None if hickory_proto::op::Message::from_vec(&query).is_err() => {
            bad("malformed dns message")
        }
        None => doh_resp(
            http::StatusCode::FORBIDDEN,
            "text/plain",
            b"refused".to_vec(),
            None,
        ),
    }
}

async fn serve_doh(
    l: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    resolver: Resolver,
    cfg: Arc<TlsConfig>,
    mut stop: watch::Receiver<bool>,
) {
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    let path: Arc<str> = cfg.doh_path.as_str().into();
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((tcp, peer)) = r else { continue };
                if !cfg.allows(peer.ip()) {
                    continue;
                }
                crate::api::onboarding::seen(peer.ip(), Transport::Doh);
                let (acceptor, resolver, path) = (acceptor.clone(), resolver.clone(), path.clone());
                tokio::spawn(async move {
                    let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await else { return };
                    let svc = hyper::service::service_fn(move |req| {
                        let (resolver, path) = (resolver.clone(), path.clone());
                        async move { Ok::<_, std::convert::Infallible>(doh_handle(req, peer.ip(), resolver, path).await) }
                    });
                    let mut b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                    b.http1().timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(10));
                    b.http2().timer(TokioTimer::new()).keep_alive_interval(Duration::from_secs(30)).max_concurrent_streams(100);
                    let conn = b.serve_connection(TokioIo::new(tls), svc);
                    let _ = tokio::time::timeout(Duration::from_secs(300), conn).await;
                });
            }
        }
    }
}

async fn serve_doq(
    ep: quinn::Endpoint,
    resolver: Resolver,
    cfg: Arc<TlsConfig>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = stop.changed() => {
                ep.close(0u32.into(), b"shutdown");
                return;
            }
            inc = ep.accept() => {
                let Some(inc) = inc else { return };
                if !cfg.allows(inc.remote_address().ip()) {
                    inc.ignore();
                    continue;
                }
                let resolver = resolver.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else { return };
                    let peer = conn.remote_address().ip();
                    crate::api::onboarding::seen(peer, Transport::Doq);
                    // RFC 9250: one query per client-initiated bidirectional stream.
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let resolver = resolver.clone();
                        tokio::spawn(async move {
                            let mut len = [0u8; 2];
                            if recv.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                            if recv.read_exact(&mut buf).await.is_err() {
                                return;
                            }
                            crate::metrics::global().transport(Transport::Doq);
                            let resp = if resolver.ratelimit().enabled() { resolver.handle_bytes_limited(peer, &buf, true).await } else { resolver.handle_bytes(peer, &buf).await };
                            let Some(resp) = resp else {
                                let _ = send.reset(0x2u32.into()); // DOQ_PROTOCOL_ERROR-ish refusal
                                return;
                            };
                            let mut out = (resp.len() as u16).to_be_bytes().to_vec();
                            out.extend_from_slice(&resp);
                            if send.write_all(&out).await.is_ok() {
                                let _ = send.finish();
                                let _ = send.stopped().await;
                            }
                        });
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(name: &str) -> (String, String) {
        let ck = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
        (ck.cert.pem(), ck.signing_key.serialize_pem())
    }

    #[test]
    fn validate_cert_source() {
        let base = TlsConfig {
            dot_listen: vec![],
            doh_listen: vec![],
            doh_path: default_doh_path(),
            doq_listen: vec![],
            cert_file: None,
            key_file: None,
            acme: None,
            acl: vec![],
        };
        assert!(base.validate().is_err());
        let files = TlsConfig {
            cert_file: Some("c".into()),
            key_file: Some("k".into()),
            ..base.clone()
        };
        files.validate().unwrap();
        assert!(
            TlsConfig {
                key_file: None,
                ..files.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            TlsConfig {
                doh_path: "dns".into(),
                ..files
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn store_installs_and_reports_expiry() {
        let (c, k) = pair("a.test");
        let s = CertStore::default();
        assert!(!s.is_loaded());
        s.install_pem(c.as_bytes(), k.as_bytes()).unwrap();
        assert!(s.not_after().unwrap() > SystemTime::now());
        assert_eq!(pem_not_after(c.as_bytes()), s.not_after());
        // Mismatched key is rejected and keeps the old cert.
        let (_, k2) = pair("b.test");
        assert!(s.install_pem(c.as_bytes(), k2.as_bytes()).is_err());
        assert!(s.is_loaded());
    }

    #[tokio::test]
    async fn watcher_hot_reloads_changed_files() {
        let dir = std::env::temp_dir().join(format!("warren-tlsw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cp, kp) = (dir.join("c.pem"), dir.join("k.pem"));
        let (c, k) = pair("one.test");
        std::fs::write(&cp, &c).unwrap();
        std::fs::write(&kp, &k).unwrap();
        let store = Arc::new(CertStore::default());
        load_files(&store, &cp, &kp).unwrap();
        let first = store.0.load_full().unwrap().cert[0].clone();
        let (tx, rx) = watch::channel(false);
        tokio::spawn(watch_files(
            store.clone(),
            cp.clone(),
            kp.clone(),
            Duration::from_millis(20),
            rx,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (c2, k2) = pair("two.test");
        // Bump mtimes explicitly (coarse filesystem timestamps).
        std::fs::write(&cp, &c2).unwrap();
        std::fs::write(&kp, &k2).unwrap();
        let later = SystemTime::now() + Duration::from_secs(5);
        std::fs::File::options()
            .write(true)
            .open(&cp)
            .unwrap()
            .set_modified(later)
            .unwrap();
        for _ in 0..200 {
            if store.0.load_full().unwrap().cert[0] != first {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_ne!(store.0.load_full().unwrap().cert[0], first);
        let _ = tx.send(true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acl_filter() {
        let mut c = TlsConfig {
            dot_listen: vec![],
            doh_listen: vec![],
            doh_path: default_doh_path(),
            doq_listen: vec![],
            cert_file: None,
            key_file: None,
            acme: None,
            acl: vec![],
        };
        assert!(c.allows("8.8.8.8".parse().unwrap()));
        c.acl = vec!["10.0.0.0/8".parse().unwrap()];
        assert!(c.allows("10.1.1.1".parse().unwrap()));
        assert!(c.allows("::ffff:10.1.1.1".parse().unwrap()));
        assert!(!c.allows("8.8.8.8".parse().unwrap()));
    }
}
