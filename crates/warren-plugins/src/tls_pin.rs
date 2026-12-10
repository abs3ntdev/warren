//! `wasi:http` TLS for self-signed appliances (router / controller UIs, NAS boxes...).
//!
//! `capabilities.tls_pins` (host -> SHA-256 of the leaf certificate DER) or
//! `capabilities.insecure_tls` (hosts) replace web PKI verification for those hosts only.
//! Handshake signatures are still verified with the rustls ring provider, so a pin cannot
//! be satisfied by replaying the certificate without its key. Every other host keeps
//! wasmtime's default sender (webpki roots).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use wasmtime_wasi_http::{Error, RequestOptions, WasiBody};

/// How the certificate of one host is checked.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TlsMode {
    /// Leaf certificate DER must hash to this (lowercase hex, 64 chars).
    Pin(String),
    /// Any certificate (handshake signature still verified).
    Insecure,
}

#[derive(Debug)]
struct Verifier {
    mode: TlsMode,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match &self.mode {
            TlsMode::Insecure => Ok(ServerCertVerified::assertion()),
            TlsMode::Pin(want) => {
                let got = hex::encode(Sha256::digest(end_entity.as_ref()));
                if got.eq_ignore_ascii_case(want) {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(rustls::Error::General(format!(
                        "certificate sha256 {got} does not match tls_pins"
                    )))
                }
            }
        }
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

/// How TLS is configured for an outgoing plugin HTTP connection.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TransportTls {
    /// Plaintext HTTP.
    None,
    /// Standard HTTPS verified against `webpki_roots`.
    WebPki,
    /// HTTPS with a per-host `tls_pins` or `insecure_tls` override.
    Custom(TlsMode),
}

pub(crate) fn client_config(mode: TlsMode) -> rustls::ClientConfig {
    // ring is kept for static musl cross-compilation
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports default versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier { mode, provider }))
        .with_no_client_auth()
}

fn default_client_config() -> Arc<rustls::ClientConfig> {
    static CFG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        // ring is kept for static musl cross-compilation
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("ring supports default versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    })
    .clone()
}

type Io = Box<dyn Future<Output = Result<(), Error>> + Send>;

struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

/// Enforces `RequestOptions::between_bytes_timeout` across response body frames.
struct TimeoutBody<B> {
    inner: B,
    timeout: Duration,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<B> TimeoutBody<B> {
    fn new(inner: B, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            sleep: None,
        }
    }
}

impl<B> Body for TimeoutBody<B>
where
    B: Body<Error = hyper::Error> + Unpin,
{
    type Data = B::Data;
    type Error = Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(res) => {
                this.sleep = None;
                Poll::Ready(res.map(|r| r.map_err(Error::from)))
            }
            Poll::Pending => {
                let sleep = this
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(this.timeout)));
                if sleep.as_mut().poll(cx).is_ready() {
                    this.sleep = None;
                    Poll::Ready(Some(Err(Error::ConnectionReadTimeout)))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Send one HTTP or HTTPS request directly to pre-validated `addrs` (avoiding any second DNS
/// lookup so DNS rebinding cannot redirect the connection), using the original URI hostname for
/// TLS SNI and the `Host` header.
pub(crate) async fn send_pinned(
    mut req: http::Request<WasiBody>,
    options: Option<RequestOptions>,
    addrs: Vec<std::net::SocketAddr>,
    tls: TransportTls,
) -> Result<(http::Response<WasiBody>, Io), Error> {
    let auth = req
        .uri()
        .authority()
        .ok_or(Error::HttpRequestUriInvalid)?
        .clone();
    let host = auth
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string();
    let ct = options
        .and_then(|o| o.connect_timeout)
        .unwrap_or(Duration::from_secs(30));
    let fb = options
        .and_then(|o| o.first_byte_timeout)
        .unwrap_or(Duration::from_secs(60));
    let bb = options
        .and_then(|o| o.between_bytes_timeout)
        .unwrap_or(Duration::from_secs(60));
    let connect = async {
        let tcp = tokio::net::TcpStream::connect(addrs.as_slice())
            .await
            .map_err(Error::Connect)?;
        match tls {
            TransportTls::None => {
                let (sender, conn) =
                    hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
                        .await
                        .map_err(Error::from)?;
                Ok::<_, Error>((
                    sender,
                    AbortOnDrop(Some(tokio::spawn(async move {
                        conn.await.map_err(Error::from)
                    }))),
                ))
            }
            TransportTls::WebPki | TransportTls::Custom(_) => {
                let name = match host.parse::<std::net::IpAddr>() {
                    Ok(ip) => ServerName::from(ip),
                    Err(_) => {
                        ServerName::try_from(host).map_err(|_| Error::HttpRequestUriInvalid)?
                    }
                };
                let cfg = match tls {
                    TransportTls::Custom(mode) => Arc::new(client_config(mode)),
                    TransportTls::WebPki => default_client_config(),
                    TransportTls::None => unreachable!(),
                };
                let tls_stream = tokio_rustls::TlsConnector::from(cfg)
                    .connect(name, tcp)
                    .await
                    .map_err(Error::Tls)?;
                let (sender, conn) =
                    hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls_stream))
                        .await
                        .map_err(Error::from)?;
                Ok((
                    sender,
                    AbortOnDrop(Some(tokio::spawn(async move {
                        conn.await.map_err(Error::from)
                    }))),
                ))
            }
        }
    };
    let (mut sender, mut conn) = tokio::time::timeout(ct, connect)
        .await
        .map_err(|_| Error::ConnectionTimeout)??;
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    *req.uri_mut() = http::Uri::builder()
        .path_and_query(pq)
        .build()
        .map_err(|_| Error::HttpRequestUriInvalid)?;
    if !req.headers().contains_key(http::header::HOST)
        && let Ok(v) = http::HeaderValue::from_str(auth.as_str())
    {
        req.headers_mut().insert(http::header::HOST, v);
    }
    let res = tokio::time::timeout(fb, sender.send_request(req))
        .await
        .map_err(|_| Error::ConnectionReadTimeout)?
        .map_err(Error::from)?;
    let res = res.map(|b| TimeoutBody::new(b, bb).boxed_unsync());
    let io: Io = Box::new(async move {
        let Some(h) = conn.0.take() else {
            return Ok(());
        };
        match h.await {
            Ok(r) => r,
            Err(_) => Ok(()),
        }
    });
    Ok((res, io))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_mismatch_is_rejected_and_match_accepted() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let pin = hex::encode(Sha256::digest(der.as_ref()));
        // ring is kept for static musl cross-compilation
        #[allow(deprecated)]
        let p = Arc::new(rustls::crypto::ring::default_provider());
        let name = ServerName::try_from("localhost").unwrap();
        let ok = Verifier {
            mode: TlsMode::Pin(pin.to_uppercase()),
            provider: p.clone(),
        };
        assert!(
            ok.verify_server_cert(&der, &[], &name, &[], UnixTime::now())
                .is_ok()
        );
        let bad = Verifier {
            mode: TlsMode::Pin("00".repeat(32)),
            provider: p.clone(),
        };
        assert!(
            bad.verify_server_cert(&der, &[], &name, &[], UnixTime::now())
                .is_err()
        );
        let any = Verifier {
            mode: TlsMode::Insecure,
            provider: p,
        };
        assert!(
            any.verify_server_cert(&der, &[], &name, &[], UnixTime::now())
                .is_ok()
        );
    }
}
