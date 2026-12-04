//! `wasi:http` TLS for self-signed appliances (router / controller UIs, NAS boxes...).
//!
//! `capabilities.tls_pins` (host -> SHA-256 of the leaf certificate DER) or
//! `capabilities.insecure_tls` (hosts) replace web PKI verification for those hosts only.
//! Handshake signatures are still verified with the rustls ring provider, so a pin cannot
//! be satisfied by replaying the certificate without its key. Every other host keeps
//! wasmtime's default sender (webpki roots).

use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt;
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

pub(crate) fn client_config(mode: TlsMode) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports default versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Verifier { mode, provider }))
        .with_no_client_auth()
}

type Io = Box<dyn std::future::Future<Output = Result<(), Error>> + Send>;

/// Send one HTTPS request with `mode` verification (HTTP/1.1, same timeouts as wasmtime's sender).
pub(crate) async fn send(
    mut req: http::Request<WasiBody>,
    options: Option<RequestOptions>,
    mode: TlsMode,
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
        .to_string();
    let addr = format!("{}:{}", auth.host(), auth.port_u16().unwrap_or(443));
    let ct = options
        .and_then(|o| o.connect_timeout)
        .unwrap_or(Duration::from_secs(30));
    let fb = options
        .and_then(|o| o.first_byte_timeout)
        .unwrap_or(Duration::from_secs(60));
    let name = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ServerName::from(ip),
        Err(_) => ServerName::try_from(host).map_err(|_| Error::HttpRequestUriInvalid)?,
    };
    let connect = async {
        let tcp = tokio::net::TcpStream::connect(&addr)
            .await
            .map_err(Error::Connect)?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client_config(mode)))
            .connect(name, tcp)
            .await
            .map_err(Error::Tls)?;
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
            .await
            .map_err(Error::from)
    };
    let (mut sender, conn) = tokio::time::timeout(ct, connect)
        .await
        .map_err(|_| Error::ConnectionTimeout)??;
    let conn = tokio::spawn(conn);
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
    let res = res.map(|b| b.map_err(Error::from).boxed_unsync());
    let io: Io = Box::new(async move {
        match conn.await {
            Ok(r) => r.map_err(Error::from),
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
