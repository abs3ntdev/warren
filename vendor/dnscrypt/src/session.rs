//! `DNSCrypt` sessions: certificate fetch, X25519 key agreement and encrypted
//! queries, optionally through an Anonymized `DNSCrypt` relay.

use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;

use tokio::task::JoinSet;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

use crate::cert::{Cert, verify_cert};
use crate::crypto::CipherSuite;
use crate::net::{self, Transport};
use crate::packet::{
    DomainName, answers, build_query, is_truncated, pad_query, rcode, unpad_response,
};
use crate::{Error, RecordType, Relay, Resolver, Response, Timeouts};

/// Prefix of every `DNSCrypt` resolver response.
pub(crate) const RESOLVER_MAGIC: [u8; 8] = *b"r6fnvWj8";

/// Queries are padded to at least this many bytes. Resolvers never send a UDP
/// response larger than the query, so this also bounds truncation. Relays
/// forward over UDP, so this stays below the size where IP fragmentation, often
/// dropped, would start.
const QUERY_MIN_PAD_LEN: usize = 1024;

/// At most this many sessions are kept, one per distinct provider.
const MAX_SESSIONS: usize = 3;

/// An established session with one resolver.
pub(crate) struct Session {
    provider_name: String,
    addr: SocketAddr,
    relay: Option<SocketAddr>,
    client_pk: [u8; 32],
    client_magic: [u8; 8],
    shared_key: Zeroizing<[u8; 32]>,
    serial: u32,
    ts_start: u32,
    ts_end: u32,
    fetched_at_unix: u64,
    suite: CipherSuite,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("provider_name", &self.provider_name)
            .field("addr", &self.addr)
            .field("relay", &self.relay)
            .field("suite", &self.suite)
            .field("serial", &self.serial)
            .field("ts_start", &self.ts_start)
            .field("ts_end", &self.ts_end)
            .field("fetched_at_unix", &self.fetched_at_unix)
            .finish_non_exhaustive()
    }
}

/// Fetch certificates from all `resolvers` concurrently and keep a session
/// for each of the first [`MAX_SESSIONS`] distinct providers that answer.
/// Returns as soon as that many providers are covered, without waiting for
/// slower endpoints.
///
/// With `relays`, every resolver is reached through a random relay on a
/// different IP, and never directly. When `require_relay` is `true`, an empty
/// relay list or a relay list with no relay on a different IP fails closed
/// instead of contacting the resolver directly.
///
/// # Errors
///
/// [`Error::Protocol`] if `require_relay` is `true` and no relays are
/// configured, or [`Error::AllResolversFailed`] if no session could be
/// established.
pub(crate) async fn establish(
    resolvers: &[Resolver],
    relays: &[Relay],
    require_relay: bool,
    timeouts: Timeouts,
) -> Result<Vec<Session>, Error> {
    if require_relay && relays.is_empty() {
        return Err(Error::Protocol(
            "anonymized relay required but none configured",
        ));
    }
    let wanted = resolvers
        .iter()
        .map(|r| r.provider_pk)
        .collect::<HashSet<_>>()
        .len()
        .min(MAX_SESSIONS);
    let mut fetches = JoinSet::new();
    for resolver in resolvers.iter().cloned() {
        let relay = pick_relay(&resolver, relays, require_relay);
        fetches.spawn(async move {
            let session = match relay {
                Ok(relay) => fetch_cert(&resolver, relay, timeouts)
                    .await
                    .and_then(|cert| {
                        Session::new(&resolver.provider_name, resolver.addr, relay, &cert)
                    }),
                Err(e) => Err(e),
            };
            (resolver.addr, resolver.provider_pk, session)
        });
    }

    let mut sessions = Vec::new();
    let mut providers = HashSet::new();
    let mut failures = Vec::new();
    while sessions.len() < wanted
        && let Some(joined) = fetches.join_next().await
    {
        let Ok((addr, provider_pk, session)) = joined else {
            continue;
        };
        match session {
            Ok(session) if providers.insert(provider_pk) => sessions.push(session),
            Ok(_) => {}
            Err(e) => failures.push((addr, e)),
        }
    }

    if sessions.is_empty() {
        Err(Error::AllResolversFailed(failures))
    } else {
        Ok(sessions)
    }
}

/// A random relay not sharing the resolver's IP, or `None` to go direct when
/// no relays are configured and `require_relay` is `false`.
fn pick_relay(
    resolver: &Resolver,
    relays: &[Relay],
    require_relay: bool,
) -> Result<Option<SocketAddr>, Error> {
    if relays.is_empty() {
        return if require_relay {
            Err(Error::Protocol(
                "anonymized relay required but none configured",
            ))
        } else {
            Ok(None)
        };
    }
    let usable: Vec<_> = relays
        .iter()
        .filter(|relay| relay.addr.ip() != resolver.addr.ip())
        .collect();
    usable
        .get(crate::random_index(usable.len()))
        .map(|relay| Some(relay.addr))
        .ok_or(Error::Protocol(
            "no relay on a different IP than the resolver",
        ))
}

/// Fetch the provider's certificates, preferring the highest serial and then
/// the preferred cipher suite.
///
/// # Errors
///
/// [`Error::InvalidCertificate`] if certificates were served but none is
/// valid; [`Error::Protocol`] if the response carries none at all.
async fn fetch_cert(
    resolver: &Resolver,
    relay: Option<SocketAddr>,
    timeouts: Timeouts,
) -> Result<Cert, Error> {
    let name = DomainName::new(&resolver.provider_name)?;
    let txid: [u8; 2] = crate::random_bytes();
    // Padded so relays, which only forward answers smaller than the query,
    // let the certificates through.
    let query = &build_query(&name, RecordType::TXT, txid, QUERY_MIN_PAD_LEN);
    let open = move |response: &[u8]| match response.get(..2) {
        None => Err(Error::Protocol("certificate response too short")),
        Some(id) if id != txid => Err(Error::Protocol("certificate response txid mismatch")),
        Some(_) => Ok(response.to_vec()),
    };
    let addr = resolver.addr;
    let send = move |transport| net::exchange(addr, relay, query, transport, timeouts, open);
    let response = match send(Transport::Udp).await {
        Ok(response) if !is_truncated(&response) => response,
        _ => send(Transport::Tcp).await?,
    };

    let certs: Vec<_> = answers(&response).filter_map(|r| r.txt()).collect();
    if certs.is_empty() {
        return Err(Error::Protocol("no certificate in response"));
    }
    certs
        .iter()
        .filter_map(|cert| verify_cert(cert, &resolver.provider_pk))
        .max_by_key(|cert| (cert.serial, cert.cipher_suite))
        .ok_or(Error::InvalidCertificate)
}

impl Session {
    fn new(
        provider_name: &str,
        addr: SocketAddr,
        relay: Option<SocketAddr>,
        cert: &Cert,
    ) -> Result<Self, Error> {
        let secret = EphemeralSecret::random();
        let client_pk = PublicKey::from(&secret).to_bytes();
        let shared = secret.diffie_hellman(&PublicKey::from(cert.resolver_pk));
        // Only a low-order resolver key, never legitimate, gives an all-zero secret.
        if !shared.was_contributory() {
            return Err(Error::InvalidCertificate);
        }
        let shared_key = cert.cipher_suite.derive_key(shared.as_bytes());

        Ok(Self {
            provider_name: provider_name.to_owned(),
            addr,
            relay,
            client_pk,
            client_magic: cert.client_magic,
            shared_key,
            serial: cert.serial,
            ts_start: cert.ts_start,
            ts_end: cert.ts_end,
            fetched_at_unix: crate::unix_now(),
            suite: cert.cipher_suite,
        })
    }

    pub(crate) fn provider_name(&self) -> &str {
        &self.provider_name
    }

    pub(crate) const fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) const fn relay(&self) -> Option<SocketAddr> {
        self.relay
    }

    pub(crate) const fn serial(&self) -> u32 {
        self.serial
    }

    pub(crate) const fn ts_start(&self) -> u32 {
        self.ts_start
    }

    pub(crate) const fn ts_end(&self) -> u32 {
        self.ts_end
    }

    pub(crate) const fn fetched_at_unix(&self) -> u64 {
        self.fetched_at_unix
    }

    pub(crate) const fn cipher_suite(&self) -> CipherSuite {
        self.suite
    }

    pub(crate) fn is_valid_at(&self, unix_now: u64) -> bool {
        unix_now < u64::from(self.ts_end)
    }

    pub(crate) fn remaining_secs_at(&self, unix_now: u64) -> u64 {
        u64::from(self.ts_end).saturating_sub(unix_now)
    }

    /// Query `name` for `rtype` records.
    ///
    /// # Errors
    ///
    /// [`Error::ServerFailure`] if the response code is neither NOERROR nor
    /// NXDOMAIN, or any transport, authentication or protocol error.
    pub(crate) async fn query(
        &self,
        name: &DomainName,
        rtype: RecordType,
        timeouts: Timeouts,
    ) -> Result<Response, Error> {
        let txid: [u8; 2] = crate::random_bytes();
        let query = build_query(name, rtype, txid, 0);
        let response = self.raw_query(&query, timeouts).await?;
        match rcode(&response) {
            Some(0 | 3) => Ok(Response::new(response)),
            Some(code) => Err(Error::ServerFailure(code)),
            None => Err(Error::Protocol("response header too short")),
        }
    }

    pub(crate) async fn raw_query(
        &self,
        query: &[u8],
        timeouts: Timeouts,
    ) -> Result<Vec<u8>, Error> {
        let response = match self.exchange(query, Transport::Udp, timeouts).await {
            Ok(response) if !is_truncated(&response) => response,
            Ok(_) | Err(Error::Network(_)) => {
                self.exchange(query, Transport::Tcp, timeouts).await?
            }
            Err(e) => return Err(e),
        };
        // Only possible through a relay, which forwards TCP queries over UDP.
        if is_truncated(&response) {
            return Err(Error::Protocol("response too large to be relayed"));
        }
        if response.len() < 12 || response.get(..2) != query.get(..2) {
            return Err(Error::Protocol("inner txid mismatch"));
        }
        Ok(response)
    }

    /// Encrypt `query` under a fresh nonce, send it, and return the
    /// decrypted, unpadded response.
    async fn exchange(
        &self,
        query: &[u8],
        transport: Transport,
        timeouts: Timeouts,
    ) -> Result<Vec<u8>, Error> {
        let client_nonce: [u8; 12] = crate::random_bytes();
        let sealed = self.suite.seal(
            &self.shared_key,
            &query_nonce(client_nonce),
            &pad_query(query, QUERY_MIN_PAD_LEN),
        );
        let packet = [
            self.client_magic.as_slice(),
            &self.client_pk,
            &client_nonce,
            &sealed,
        ]
        .concat();

        net::exchange(
            self.addr,
            self.relay,
            &packet,
            transport,
            timeouts,
            |response| unpad_response(self.open(response, &client_nonce)?),
        )
        .await
    }

    fn open(&self, response: &[u8], client_nonce: &[u8; 12]) -> Result<Vec<u8>, Error> {
        const TOO_SHORT: Error = Error::Protocol("response packet too short");
        let (magic, rest) = response.split_first_chunk::<8>().ok_or(TOO_SHORT)?;
        let (nonce, sealed) = rest.split_first_chunk::<24>().ok_or(TOO_SHORT)?;
        if *magic != RESOLVER_MAGIC {
            return Err(Error::Protocol("invalid resolver magic"));
        }
        if !nonce.starts_with(client_nonce) {
            return Err(Error::Protocol(
                "client nonce mismatch in resolver response",
            ));
        }
        self.suite.open(&self.shared_key, nonce, sealed)
    }
}

/// The client half of the nonce followed by 12 zero bytes.
pub(crate) fn query_nonce(client_nonce: [u8; 12]) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce
        .iter_mut()
        .zip(client_nonce)
        .for_each(|(dst, src)| *dst = src);
    nonce
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::testutil::{Behavior, MockServer};
    use std::net::IpAddr;

    async fn one_session(mock: &MockServer) -> Session {
        establish(
            std::slice::from_ref(&mock.resolver),
            &[],
            false,
            Timeouts::default(),
        )
        .await
        .unwrap()
        .remove(0)
    }

    #[test]
    fn test_session_rejects_low_order_resolver_key() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        for resolver_pk in [[0u8; 32], identity] {
            let cert = Cert {
                resolver_pk,
                client_magic: rand::random(),
                serial: rand::random(),
                ts_start: 0,
                ts_end: u32::MAX,
                cipher_suite: CipherSuite::XChaCha20Poly1305,
            };
            let addr = SocketAddr::from((rand::random::<[u8; 4]>(), rand::random::<u16>()));
            assert!(matches!(
                Session::new("2.dnscrypt-cert.test", addr, None, &cert),
                Err(Error::InvalidCertificate)
            ));
        }
    }

    #[tokio::test]
    async fn test_establish_keeps_one_session_per_provider_and_hides_key() {
        let mock = MockServer::spawn(Behavior::default()).await;
        let twice = [mock.resolver.clone(), mock.resolver.clone()];
        let sessions = establish(&twice, &[], false, Timeouts::default())
            .await
            .unwrap();
        assert_eq!(sessions.len(), 1);

        let debug = format!("{sessions:?}");
        assert!(debug.contains(&mock.resolver.addr.to_string()));
        assert!(!debug.contains("key"), "{debug}");
    }

    #[tokio::test]
    async fn test_establish_tells_missing_from_invalid_certificates() {
        let mock = MockServer::spawn(Behavior::default()).await;
        let wrong_key = Resolver {
            provider_pk: rand::random(),
            ..mock.resolver.clone()
        };
        assert!(matches!(
            establish(&[wrong_key], &[], false, Timeouts::default()).await,
            Err(Error::AllResolversFailed(f)) if matches!(f.as_slice(), [(_, Error::InvalidCertificate)])
        ));

        mock.refuse_certs();
        assert!(matches!(
            establish(
                std::slice::from_ref(&mock.resolver),
                &[],
                false,
                Timeouts::default()
            )
            .await,
            Err(Error::AllResolversFailed(f)) if matches!(f.as_slice(), [(_, Error::Protocol(m))] if m.contains("no certificate"))
        ));
    }

    #[tokio::test]
    async fn test_establish_does_not_wait_for_covered_providers() {
        let mock = MockServer::spawn(Behavior::default()).await;
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolvers = [
            Resolver {
                addr: silent.local_addr().unwrap(),
                ..mock.resolver.clone()
            },
            mock.resolver.clone(),
        ];
        let sessions = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            establish(&resolvers, &[], false, Timeouts::default()),
        )
        .await;
        assert_eq!(sessions.unwrap().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_open_rejects_malformed_responses() {
        let mock = MockServer::spawn(Behavior::default()).await;
        let session = one_session(&mock).await;
        let client_nonce: [u8; 12] = rand::random();
        let mut packet = [RESOLVER_MAGIC.as_slice(), &client_nonce, &[0u8; 28]].concat();

        assert!(
            matches!(session.open(&packet[..31], &client_nonce), Err(Error::Protocol(m)) if m.contains("too short"))
        );
        assert!(matches!(
            session.open(&packet, &client_nonce),
            Err(Error::AuthenticationFailure)
        ));
        assert!(
            matches!(session.open(&packet, &rand::random()), Err(Error::Protocol(m)) if m.contains("nonce"))
        );
        packet[0] ^= 1;
        assert!(
            matches!(session.open(&packet, &client_nonce), Err(Error::Protocol(m)) if m.contains("magic"))
        );
    }

    #[tokio::test]
    async fn test_truncated_udp_retries_over_tcp_with_fresh_nonce() {
        let mock = MockServer::spawn(Behavior {
            truncate: &[Transport::Udp],
            ..Behavior::default()
        })
        .await;
        let session = one_session(&mock).await;
        let response = session
            .query(&mock.name(), RecordType::AAAA, Timeouts::default())
            .await
            .unwrap();
        let ips: Vec<_> = response.records().filter_map(|r| r.ip()).collect();
        assert_eq!(
            ips,
            mock.ips
                .iter()
                .copied()
                .filter(IpAddr::is_ipv6)
                .collect::<Vec<_>>()
        );

        let nonces = mock.log().query_nonces;
        assert_eq!(nonces.len(), 2, "UDP then TCP");
        assert_ne!(nonces[0], nonces[1]);

        let always_truncated = MockServer::spawn(Behavior {
            truncate: &[Transport::Udp, Transport::Tcp],
            ..Behavior::default()
        })
        .await;
        let session = one_session(&always_truncated).await;
        assert!(matches!(
            session.query(&always_truncated.name(), RecordType::A, Timeouts::default()).await,
            Err(Error::Protocol(m)) if m.contains("too large")
        ));
    }

    #[tokio::test]
    async fn test_query_rejects_inner_txid_mismatch() {
        let mock = MockServer::spawn(Behavior {
            wrong_txid: true,
            ..Behavior::default()
        })
        .await;
        let session = one_session(&mock).await;
        assert!(matches!(
            session
                .query(&mock.name(), RecordType::A, Timeouts::default())
                .await,
            Err(Error::Protocol("inner txid mismatch"))
        ));
    }
}
