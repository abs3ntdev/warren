//! Stamp identity is distinct from the socket address. Pins constrain the authenticated
//! WebPKI path, not the arbitrary list of certificates supplied by the peer.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use dns_stamp_parser::{Addr, DnsStamp};
use hickory_proto::op::Message;
use quick_cache::sync::Cache;
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ring::default_provider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime},
};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    sync::{Arc, LazyLock},
};
use tokio_rustls::TlsConnector;

enum Target {
    Plain(SocketAddr),
    Crypt(dnscrypt::Client),
    Secure {
        addr: Option<SocketAddr>,
        port: u16,
        host: String,
        protocol: Protocol,
        bootstrap: super::bootstrap::Bootstrap,
        connector: TlsConnector,
    },
}
enum Protocol {
    Https(String),
    Tls,
    Quic,
}

fn parse(stamp: &str) -> Result<Target> {
    ensure!(stamp.len() <= 8192, "oversized DNS stamp");
    let raw = URL_SAFE_NO_PAD.decode(
        stamp
            .strip_prefix("sdns://")
            .context("missing stamp scheme")?,
    )?;
    let len = usize::from(*raw.get(9).context("missing stamp address")?);
    let address = std::str::from_utf8(raw.get(10..10 + len).context("short stamp address")?)?;
    if raw[0] == 0 {
        ensure!(raw.len() == 10 + len, "trailing plain stamp data");
        let addr = super::parse_addr(address, 53)?;
        safe(addr)?;
        return Ok(Target::Plain(addr));
    }
    match DnsStamp::decode(stamp)? {
        DnsStamp::DnsCrypt(_) => {
            let resolver = dnscrypt::Resolver::from_stamp(stamp)?;
            safe(resolver.addr)?;
            rustls::pki_types::DnsName::try_from(resolver.provider_name.as_ref())?;
            Ok(Target::Crypt(dnscrypt::Client::new(vec![resolver])))
        }
        d @ (DnsStamp::DnsOverHttps(_) | DnsStamp::DnsOverTls(_) | DnsStamp::DnsOverQuic(_)) => {
            let (addr, hashes, hostname, ips, protocol) = match d {
                DnsStamp::DnsOverHttps(d) => {
                    ensure!(
                        d.path.starts_with('/')
                            && d.path.is_ascii()
                            && !d.path.contains(['#', '?', '\\']),
                        "invalid stamp path"
                    );
                    d.path.parse::<http::uri::PathAndQuery>()?;
                    (
                        d.addr,
                        d.hashi,
                        d.hostname,
                        d.bootstrap_ipi,
                        Protocol::Https(d.path),
                    )
                }
                DnsStamp::DnsOverTls(d) | DnsStamp::DnsOverQuic(d) => (
                    d.addr,
                    d.hashi,
                    d.hostname,
                    d.bootstrap_ipi,
                    if raw[0] == 3 {
                        Protocol::Tls
                    } else {
                        Protocol::Quic
                    },
                ),
                _ => unreachable!(),
            };
            // The upstream parser filters empty VLP entries. An empty pin list must be
            // exactly one zero byte: never normalize malformed entries into 'no pins'.
            let mut index = 10 + usize::from(*raw.get(9).context("missing stamp address")?);
            let first = index;
            loop {
                let n = *raw.get(index).context("missing stamp pin list")?;
                ensure!(
                    (n == 0 && index == first) || n & 0x7f == 32,
                    "invalid stamp certificate hash"
                );
                index += 1 + usize::from(n & 0x7f);
                if n & 0x80 == 0 {
                    break;
                }
            }
            let bootstrap = if ips.is_empty() {
                Default::default()
            } else {
                super::bootstrap::Bootstrap::new(
                    &ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
                )?
            };
            ensure!(!hostname.contains('@'), "invalid stamp authority");
            let authority = hostname.parse::<http::uri::Authority>()?;
            let host = authority
                .host()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            ServerName::try_from(host.clone())?;
            let stamped_port = authority.port_u16();
            ensure!(
                authority.as_str() == authority.host() || stamped_port.is_some(),
                "invalid stamp authority port"
            );
            let default_port = if matches!(protocol, Protocol::Https(_)) {
                443
            } else {
                853
            };
            let (addr, port) = match addr {
                Some(Addr::SocketAddr(_)) => {
                    let a = super::parse_addr(address, default_port)?;
                    (Some(a), a.port())
                }
                Some(Addr::Port(p)) => (None, p),
                None => (None, default_port),
            };
            let port = stamped_port.unwrap_or(port);
            ensure!(port != 0, "invalid stamp port");
            let connector = if hashes.is_empty() {
                super::tls_connector()
            } else {
                connector(hashes, webpki_roots::TLS_SERVER_ROOTS.to_vec())?
            };
            let addr = addr
                .map(|a| SocketAddr::new(a.ip(), port))
                .or_else(|| host.parse().ok().map(|ip| SocketAddr::new(ip, port)));
            if let Some(a) = addr {
                safe(a)?;
            }
            Ok(Target::Secure {
                addr,
                port,
                host,
                protocol,
                bootstrap,
                connector,
            })
        }
        _ => bail!("unsupported DNS stamp protocol"),
    }
}

fn safe(addr: SocketAddr) -> Result<()> {
    let ip = addr.ip().to_canonical();
    ensure!(
        addr.port() != 0
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && ip != std::net::Ipv4Addr::BROADCAST,
        "invalid stamp destination {addr}"
    );
    Ok(())
}
fn target(stamp: &str) -> Result<Arc<Target>> {
    static TARGETS: LazyLock<Cache<String, Arc<Target>>> = LazyLock::new(|| Cache::new(128));
    TARGETS.get_or_insert_with(stamp, || parse(stamp).map(Arc::new))
}
pub(super) fn bootstrap_host(
    stamp: &str,
) -> Result<Option<(String, u16, super::bootstrap::Bootstrap)>> {
    Ok(match &*target(stamp)? {
        Target::Secure {
            addr: None,
            host,
            port,
            bootstrap,
            ..
        } => Some((host.clone(), *port, bootstrap.clone())),
        _ => None,
    })
}
pub(super) async fn query_at(stamp: &str, addr: SocketAddr, req: &Message) -> Result<Message> {
    safe(addr)?;
    match &*target(stamp)? {
        Target::Secure {
            addr: None,
            port,
            host,
            protocol,
            connector,
            ..
        } if addr.port() == *port => protocol.exchange(addr, host, req, connector).await,
        _ => bail!("not a matching hostname stamp"),
    }
}
impl Protocol {
    async fn exchange(
        &self,
        addr: SocketAddr,
        host: &str,
        req: &Message,
        connector: &TlsConnector,
    ) -> Result<Message> {
        match self {
            Self::Https(path) => super::doh::query(addr, host, path, req, connector.clone()).await,
            Self::Quic => {
                super::quic_client::exchange(addr, host, None, req, connector.config()).await
            }
            Self::Tls => {
                let tcp = tokio::net::TcpStream::connect(addr).await?;
                let mut tls = connector
                    .connect(ServerName::try_from(host.to_owned())?, tcp)
                    .await?;
                let wire = super::stream_exchange(&mut tls, &req.to_vec()?).await?;
                super::check(req, Message::from_vec(&wire)?)
            }
        }
    }
}
pub(super) async fn query(stamp: &str, req: &Message) -> Result<Message> {
    let target = target(stamp)?;
    match &*target {
        Target::Plain(addr) => Box::pin(super::Upstream::Udp(*addr).literal_query(req)).await,
        Target::Crypt(client) => super::check(
            req,
            Message::from_vec(&client.raw_query(&req.to_vec()?).await?)?,
        ),
        Target::Secure {
            addr,
            host,
            protocol,
            connector,
            ..
        } => {
            let addr = addr.context("hostname stamp requires configured bootstrap")?;
            protocol.exchange(addr, host, req, connector).await
        }
    }
}

#[derive(Debug)]
struct Pins {
    hashes: Vec<[u8; 32]>,
    roots: Vec<TrustAnchor<'static>>,
}

fn connector(hashes: Vec<[u8; 32]>, roots: Vec<TrustAnchor<'static>>) -> Result<TlsConnector> {
    let cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pins { hashes, roots }))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

impl Pins {
    fn matches(&self, der: &[u8]) -> bool {
        x509_parser::parse_x509_certificate(der).is_ok_and(|(rest, cert)| {
            rest.is_empty()
                && self
                    .hashes
                    .contains(&Sha256::digest(cert.tbs_certificate.as_ref()).into())
        })
    }
}

impl ServerCertVerifier for Pins {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let map = |e: webpki::Error| {
            rustls::Error::General(format!("stamp certificate verification: {e}"))
        };
        let cert = webpki::EndEntityCert::try_from(leaf).map_err(map)?;
        cert.verify_is_valid_for_subject_name(name).map_err(map)?;
        let leaf_matches = self.matches(leaf);
        cert.verify_for_usage(
            default_provider().signature_verification_algorithms.all,
            &self.roots,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            Some(&|path| {
                if leaf_matches
                    || path
                        .intermediate_certificates()
                        .any(|c| self.matches(&c.der()))
                {
                    Ok(())
                } else {
                    Err(webpki::Error::UnknownIssuer)
                }
            }),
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
        verify_tls12_signature(
            m,
            c,
            d,
            &default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            m,
            c,
            d,
            &default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Query,
        rr::{Name, RecordType},
    };

    fn crypt_stamp(addr: SocketAddr, key: &[u8; 32], provider: &str) -> String {
        let mut bytes = vec![1, 0, 0, 0, 0, 0, 0, 0, 0];
        let authority = addr.to_string();
        for field in [authority.as_bytes(), key.as_slice(), provider.as_bytes()] {
            bytes.push(field.len().try_into().unwrap());
            bytes.extend_from_slice(field);
        }
        format!("sdns://{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    #[tokio::test]
    async fn dnscrypt_loopback_authenticates_provider_and_preserves_transaction() {
        let (resolver, domain, ips) = dnscrypt::loopback_resolver().await;
        let stamp = crypt_stamp(
            resolver.addr,
            &resolver.provider_pk,
            &resolver.provider_name,
        );
        let mut req = Message::query();
        req.metadata.id = 0x7afe;
        req.add_query(Query::query(
            Name::from_ascii(format!("{domain}.")).unwrap(),
            RecordType::A,
        ));
        let response = query(&stamp, &req).await.unwrap();
        assert_eq!(response.metadata.id, req.metadata.id);
        assert_eq!(
            response
                .answers
                .iter()
                .filter_map(|r| r.data.ip_addr())
                .collect::<Vec<_>>(),
            ips.into_iter()
                .filter(|ip| ip.is_ipv4())
                .collect::<Vec<_>>()
        );
        let wrong = crypt_stamp(resolver.addr, &[0; 32], &resolver.provider_name);
        assert!(query(&wrong, &req).await.is_err());
    }

    #[test]
    fn doh_pins_bind_validated_chain_and_identity() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
        let ca = |name: &str| {
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, name);
            (params, KeyPair::generate().unwrap())
        };
        let (root, key) = ca("root");
        let anchor = root.self_signed(&key).unwrap();
        let issuer = Issuer::new(root, key);
        let (sub, key) = ca("intermediate");
        let intermediate = sub.signed_by(&key, &issuer).unwrap();
        let cert = CertificateParams::new(vec!["resolver.test".to_owned()])
            .unwrap()
            .signed_by(&KeyPair::generate().unwrap(), &Issuer::new(sub, key))
            .unwrap()
            .der()
            .clone();
        let unrelated = rcgen::generate_simple_self_signed(vec!["unrelated.test".into()])
            .unwrap()
            .cert
            .der()
            .clone();
        let digest = |der: &CertificateDer<'_>| -> [u8; 32] {
            Sha256::digest(
                x509_parser::parse_x509_certificate(der)
                    .unwrap()
                    .1
                    .tbs_certificate
                    .as_ref(),
            )
            .into()
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(anchor.der().clone()).unwrap();
        for (host, pin, expected) in [
            ("resolver.test", digest(&cert), true),
            ("resolver.test", digest(intermediate.der()), true),
            ("wrong.test", digest(&cert), false),
            ("resolver.test", digest(&unrelated), false),
            ("resolver.test", Sha256::digest(&*cert).into(), false),
        ] {
            let verifier = Pins {
                hashes: vec![pin],
                roots: roots.roots.clone(),
            };
            let accepted = verifier
                .verify_server_cert(
                    &cert,
                    &[unrelated.clone(), intermediate.der().clone()],
                    &ServerName::try_from(host).unwrap(),
                    &[],
                    UnixTime::now(),
                )
                .is_ok();
            assert_eq!(accepted, expected, "{host}, {}", hex::encode(pin));
        }
    }

    #[test]
    fn malformed_doh_stamps_never_downgrade_to_unpinned() {
        let make = |pins: &[u8]| {
            let mut wire = vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            wire.extend_from_slice(pins);
            wire.extend_from_slice(b"\x0dresolver.test\x04/dns");
            format!("sdns://{}", URL_SAFE_NO_PAD.encode(wire))
        };
        assert_eq!(
            bootstrap_host(&make(&[0])).unwrap(),
            Some(("resolver.test".into(), 443, Default::default()))
        );
        for malformed in [&[0x80, 0][..], &[31, 0], &[0xa0, 0], &[]] {
            assert!(super::super::Upstream::parse(&make(malformed)).is_err());
        }
    }

    #[test]
    fn stamp_bootstrap_is_literal_and_optional_only_with_another_source() {
        use crate::upstream::Upstream;
        for family in [2, 3, 4] {
            let make = |list: &[u8]| {
                let mut wire = vec![family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                wire.extend_from_slice(b"\x0dresolver.test");
                if family == 2 {
                    wire.extend_from_slice(b"\x04/dns");
                }
                wire.extend_from_slice(list);
                format!("sdns://{}", URL_SAFE_NO_PAD.encode(wire))
            };
            let Upstream::Named {
                port, bootstrap, ..
            } = Upstream::parse_with_bootstrap(&make(b"\x89127.0.0.1\x05[::1]"), &[]).unwrap()
            else {
                panic!()
            };
            assert_eq!(port, if family == 2 { 443 } else { 853 });
            assert_eq!(
                bootstrap,
                crate::upstream::bootstrap::Bootstrap::new(&["127.0.0.1".into(), "::1".into()])
                    .unwrap()
            );
            assert!(Upstream::parse_with_bootstrap(&make(&[]), &[]).is_err());
            assert!(Upstream::parse_with_bootstrap(&make(&[]), &["127.0.0.1".into()]).is_ok());
            for invalid in [
                b"\x070.0.0.0".as_slice(),
                b"\x09localhost",
                b"\x89127.0.0.1",
            ] {
                assert!(Upstream::parse(&make(invalid)).is_err());
            }
        }
    }

    #[test]
    fn plain_stamp_requires_a_safe_literal_destination() {
        for (address, expected) in [
            ("127.0.0.1", Some("127.0.0.1:53")),
            ("[::1]:5300", Some("[::1]:5300")),
            ("localhost", None),
            ("0.0.0.0", None),
        ] {
            let mut wire = vec![0; 9];
            wire.push(address.len() as u8);
            wire.extend_from_slice(address.as_bytes());
            let parsed = parse(&format!("sdns://{}", URL_SAFE_NO_PAD.encode(wire)));
            match expected {
                Some(a) => {
                    assert!(matches!(parsed,Ok(Target::Plain(addr)) if addr==a.parse().unwrap()))
                }
                None => assert!(parsed.is_err()),
            }
        }
    }
}
