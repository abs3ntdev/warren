//! The [`Client`]: session lifecycle, failover, caching and local names.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use crate::builder::ClientBuilder;
use crate::cache::Cache;
use crate::local::{self, Local};
use crate::packet::DomainName;
use crate::session::{self, Session};
use crate::{Error, RecordType, Resolver, Response};

/// Proactively refresh certificates when 15 minutes or less remain before expiry.
const CERT_EXPIRY_LEAD_SECS: u64 = 900;

/// Cooldown between failed proactive refresh attempts while a valid session remains.
const FAILED_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

/// Snapshot of a [`Client`]'s active resolver, relay, certificate, and error state.
#[derive(Debug, Clone)]
pub struct ClientStatus {
    /// Active (or primary configured) `DNSCrypt` provider name.
    pub provider_name: String,
    /// Active (or primary configured) resolver socket address.
    pub resolver_addr: SocketAddr,
    /// `true` when the active session routes traffic through an Anonymized `DNSCrypt` relay.
    pub anonymized: bool,
    /// Configured Anonymized `DNSCrypt` relay addresses.
    pub configured_relays: Vec<SocketAddr>,
    /// Relay address currently in use by the active session, if any.
    pub active_relay: Option<SocketAddr>,
    /// Serial number of the active resolver certificate, once fetched.
    pub cert_serial: Option<u32>,
    /// Negotiated AEAD cipher suite name, once a session is established.
    pub cipher_suite: Option<&'static str>,
    /// Active certificate not-before timestamp (Unix seconds).
    pub cert_ts_start: Option<u32>,
    /// Active certificate not-after timestamp (Unix seconds).
    pub cert_ts_end: Option<u32>,
    /// Unix timestamp (seconds) when the active certificate was fetched.
    pub last_refreshed_unix: Option<u64>,
    /// Most recent certificate refresh or query error, cleared on the next successful refresh.
    pub last_error: Option<String>,
}

/// Network timeouts used by a [`Client`].
///
/// ```
/// use dnscrypt::{Client, Timeouts};
/// use std::time::Duration;
///
/// let mut timeouts = Timeouts::default();
/// timeouts.udp = Duration::from_millis(500);
/// let client = Client::builder().timeouts(timeouts).build();
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Timeouts {
    /// Timeout for each of the two UDP attempts made before falling back to
    /// TCP. Default: 1 second.
    pub udp: Duration,
    /// Timeout for a whole TCP exchange (connect, send and receive).
    /// Default: 5 seconds.
    pub tcp: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            udp: Duration::from_secs(1),
            tcp: Duration::from_secs(5),
        }
    }
}

/// A `DNSCrypt` client.
///
/// Sessions are established lazily on the first query and shared by all
/// clones. They are renewed periodically (see
/// [`ClientBuilder::cert_refresh`]), once any certificate expires, or once
/// every session has failed, with concurrent queries waiting on a single
/// refresh. A failed session is skipped until then.
/// Responses are cached per client for their lowest answer TTL, capped at 30
/// seconds.
///
/// `localhost` resolves to loopback, and special-use names such as `.local`,
/// `.onion` or `.home.arpa` are refused with [`Error::LocalName`] instead of
/// leaking to a public resolver. Configure with [`Client::builder`].
///
/// With the `reqwest` feature, `Client` also implements
/// `reqwest::dns::Resolve`.
///
/// # Example
///
/// ```no_run
/// use dnscrypt::{Client, Error};
///
/// # async fn run() -> Result<(), Error> {
/// let client = Client::default();
/// let ips = client.lookup("github.com").await?;
/// println!("github.com => {ips:?}");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct Client {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: ClientBuilder,
    sessions: Mutex<Option<Sessions>>,
    cache: Cache,
    status: RwLock<ClientStatus>,
}

#[derive(Debug)]
struct Sessions {
    list: Vec<Arc<Session>>,
    /// `None` when the refresh interval overflows, i.e. never.
    refresh_at: Option<Instant>,
    /// Backoff deadline after a failed proactive refresh while `list` is still valid.
    retry_after: Option<Instant>,
}

impl Sessions {
    fn is_fresh_at(&self, unix_now: u64) -> bool {
        self.refresh_at.is_none_or(|at| Instant::now() < at)
            && self.list.iter().all(|session| {
                session.is_valid_at(unix_now)
                    && session.remaining_secs_at(unix_now) > CERT_EXPIRY_LEAD_SECS
            })
    }
}

impl Default for Client {
    /// A client using [`DEFAULT_RESOLVERS`](crate::DEFAULT_RESOLVERS).
    fn default() -> Self {
        Self::builder().build()
    }
}

impl Client {
    /// Create a client for `resolvers` with default settings.
    ///
    /// Accepts a `&'static [Resolver]`, a `Vec<Resolver>`, an array, or an
    /// `Arc<[Resolver]>`. No network traffic happens until the first query.
    pub fn new(resolvers: impl Into<Arc<[Resolver]>>) -> Self {
        Self::builder().resolvers(resolvers).build()
    }

    /// Start configuring a client, beginning from the defaults.
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    pub(crate) fn from_builder(config: ClientBuilder) -> Self {
        let (provider_name, resolver_addr) = config.resolvers.first().map_or_else(
            || {
                (
                    String::new(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                )
            },
            |r| (r.provider_name.to_string(), r.addr),
        );
        let configured_relays = config.relays.iter().map(|r| r.addr).collect();
        let initial_status = ClientStatus {
            provider_name,
            resolver_addr,
            anonymized: false,
            configured_relays,
            active_relay: None,
            cert_serial: None,
            cipher_suite: None,
            cert_ts_start: None,
            cert_ts_end: None,
            last_refreshed_unix: None,
            last_error: None,
        };
        Self {
            inner: Arc::new(Inner {
                config,
                sessions: Mutex::new(None),
                cache: Cache::default(),
                status: RwLock::new(initial_status),
            }),
        }
    }

    /// Return a synchronous snapshot of this client's current resolver, relay,
    /// certificate, and error status.
    #[must_use]
    pub fn status(&self) -> ClientStatus {
        match self.inner.status.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Ensure the client's certificate and session are fresh, optionally forcing
    /// an immediate network refresh.
    ///
    /// When `force` is `false` and the current session is valid, has more than
    /// 900 seconds remaining before certificate expiry (`ts_end`), and was
    /// refreshed within [`ClientBuilder::cert_refresh`], this returns the
    /// current [`ClientStatus`] without performing any network I/O.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] if a refresh is needed (or forced) and establishing
    /// a fresh session fails. Any previously valid session is left intact.
    pub async fn refresh_cert(&self, force: bool) -> Result<ClientStatus, Error> {
        let config = &self.inner.config;
        let mut current = self.inner.sessions.lock().await;
        if !force {
            let now = crate::unix_now();
            if let Some(sessions) = current.as_ref()
                && sessions.is_fresh_at(now)
            {
                drop(current);
                return Ok(self.status());
            }
        }

        match session::establish(
            &config.resolvers,
            &config.relays,
            config.require_relay,
            config.timeouts,
        )
        .await
        {
            Ok(fresh) => {
                let list: Vec<_> = fresh.into_iter().map(Arc::new).collect();
                if let Some(primary) = list.first() {
                    self.record_session(primary);
                }
                *current = Some(Sessions {
                    list,
                    refresh_at: Instant::now().checked_add(config.cert_refresh),
                    retry_after: None,
                });
                drop(current);
                Ok(self.status())
            }
            Err(e) => {
                self.record_error(&e);
                drop(current);
                Err(e)
            }
        }
    }

    /// Resolve `domain` to its IPv4 and IPv6 addresses.
    ///
    /// Names set with [`ClientBuilder::host`] and `localhost` are answered
    /// locally. Special-use names and dotless names (which never have public
    /// addresses) are refused without contacting any resolver.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidDomain`] if `domain` is not a valid DNS name.
    /// - [`Error::LocalName`] if `domain` is refused locally.
    /// - [`Error::NoRecord`] if the name has no A or AAAA record.
    /// - Otherwise as [`Client::query`].
    pub async fn lookup(&self, domain: &str) -> Result<Vec<IpAddr>, Error> {
        let name = DomainName::new(domain)?;
        match local::classify(&name, &self.inner.config.hosts) {
            Some(Local::Addresses(ips)) => return Ok(ips),
            Some(Local::Refused) => return Err(Error::LocalName),
            // ICANN forbids address records on dotless names (SAC053).
            None if name.is_single_label() => return Err(Error::LocalName),
            None => {}
        }
        let cache = &self.inner.cache;
        if cache.get(&name, RecordType::A).is_none() || cache.get(&name, RecordType::AAAA).is_none()
        {
            // Otherwise both queries would retry a failed handshake in turn.
            self.sessions().await?;
        }
        addresses(
            tokio::join!(
                self.resolve(&name, RecordType::A),
                self.resolve(&name, RecordType::AAAA)
            )
            .into(),
        )
    }

    /// Query `domain` for records of type `rtype`.
    ///
    /// Sessions are tried in turn from a random starting point. A negative
    /// answer (NXDOMAIN, or NOERROR without records) is final and is returned
    /// as a [`Response`], not retried against other resolvers.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidDomain`] if `domain` is not a valid DNS name.
    /// - [`Error::LocalName`] if `domain` is `localhost`, a special-use name
    ///   or a [`ClientBuilder::host`] entry.
    /// - [`Error::AllResolversFailed`] if no session could be established.
    /// - [`Error::ServerFailure`], [`Error::AuthenticationFailure`],
    ///   [`Error::Protocol`] or [`Error::Network`] from the last session tried
    ///   if all of them failed.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use dnscrypt::{Client, RecordType};
    ///
    /// # async fn run() -> Result<(), dnscrypt::Error> {
    /// let response = Client::default().query("cloudflare.com", RecordType::HTTPS).await?;
    /// for record in response.records() {
    ///     println!("{:?}, TTL {}: {:02x?}", record.rtype, record.ttl, record.rdata);
    /// }
    /// println!("DNSSEC-validated by the resolver: {}", response.authenticated_data());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn query(&self, domain: &str, rtype: RecordType) -> Result<Response, Error> {
        let name = DomainName::new(domain)?;
        if local::classify(&name, &self.inner.config.hosts).is_some() {
            return Err(Error::LocalName);
        }
        self.resolve(&name, rtype).await
    }

    /// Forward an existing DNS message without rebuilding its header or EDNS records.
    /// Intended for a client configured with one stamped resolver.
    ///
    /// # Errors
    ///
    /// Returns an error if the query length is out of bounds, no resolver session is
    /// available, or the encrypted exchange fails.
    pub async fn raw_query(&self, query: &[u8]) -> Result<Vec<u8>, Error> {
        if !(12..=65_000).contains(&query.len()) {
            return Err(Error::Protocol("invalid query length"));
        }
        let sessions = self.sessions().await?;
        let session = sessions
            .first()
            .ok_or(Error::Protocol("no sessions available"))?;
        let result = session.raw_query(query, self.inner.config.timeouts).await;
        if let Err(ref e) = result {
            self.record_error(e);
            self.drop_sessions(&[session]).await;
        }
        result
    }

    async fn resolve(&self, name: &DomainName, rtype: RecordType) -> Result<Response, Error> {
        if let Some(response) = self.inner.cache.get(name, rtype) {
            return Ok(response);
        }

        let sessions = self.sessions().await?;
        let start = crate::random_index(sessions.len());
        let mut result = Err(Error::Protocol("no sessions available"));
        let mut failed = Vec::new();
        for session in sessions.iter().cycle().skip(start).take(sessions.len()) {
            result = session.query(name, rtype, self.inner.config.timeouts).await;
            match result {
                Ok(_) => break,
                // The session itself is healthy; only this answer failed.
                Err(Error::ServerFailure(_)) => {}
                Err(_) => failed.push(session),
            }
        }
        if !failed.is_empty() {
            self.drop_sessions(&failed).await;
        }

        if let Err(ref e) = result {
            self.record_error(e);
        }

        let response = result?;
        self.inner.cache.put(name.clone(), rtype, &response);
        Ok(response)
    }

    /// The current sessions, establishing new ones if any has expired, is
    /// within the pre-expiry refresh window, or the refresh interval has
    /// passed.
    ///
    /// The lock is held while establishing, so concurrent queries share a
    /// single handshake.
    async fn sessions(&self) -> Result<Vec<Arc<Session>>, Error> {
        let config = &self.inner.config;
        let mut current = self.inner.sessions.lock().await;
        let now = crate::unix_now();
        let valid = current
            .as_ref()
            .filter(|s| s.list.iter().all(|session| session.is_valid_at(now)));
        if let Some(sessions) = valid
            && (sessions.is_fresh_at(now)
                || sessions.retry_after.is_some_and(|at| Instant::now() < at))
        {
            return Ok(sessions.list.clone());
        }

        let stale = valid.map(|s| s.list.clone());
        let (list, retry_after): (Vec<_>, Option<Instant>) = match session::establish(
            &config.resolvers,
            &config.relays,
            config.require_relay,
            config.timeouts,
        )
        .await
        {
            Ok(fresh) => {
                let list: Vec<_> = fresh.into_iter().map(Arc::new).collect();
                if let Some(primary) = list.first() {
                    self.record_session(primary);
                }
                (list, None)
            }
            Err(e) => {
                self.record_error(&e);
                let cooldown = config.cert_refresh.min(FAILED_REFRESH_COOLDOWN);
                (stale.ok_or(e)?, Instant::now().checked_add(cooldown))
            }
        };
        *current = Some(Sessions {
            list: list.clone(),
            refresh_at: Instant::now().checked_add(config.cert_refresh),
            retry_after,
        });
        drop(current);
        Ok(list)
    }

    fn record_session(&self, session: &Session) {
        let mut status = match self.inner.status.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        session
            .provider_name()
            .clone_into(&mut status.provider_name);
        status.resolver_addr = session.addr();
        status.active_relay = session.relay();
        status.anonymized = session.relay().is_some();
        status.cert_serial = Some(session.serial());
        status.cipher_suite = Some(session.cipher_suite().as_str());
        status.cert_ts_start = Some(session.ts_start());
        status.cert_ts_end = Some(session.ts_end());
        status.last_refreshed_unix = Some(session.fetched_at_unix());
        status.last_error = None;
    }

    fn record_error(&self, err: &Error) {
        let mut status = match self.inner.status.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        status.last_error = Some(err.to_string());
    }

    /// Drop the `failed` sessions still in use; once none is left, the next
    /// query re-establishes.
    async fn drop_sessions(&self, failed: &[&Arc<Session>]) {
        let mut current = self.inner.sessions.lock().await;
        if let Some(sessions) = current.as_mut() {
            sessions
                .list
                .retain(|s| !failed.iter().any(|f| Arc::ptr_eq(s, f)));
        }
        if current.as_ref().is_some_and(|s| s.list.is_empty()) {
            *current = None;
        }
    }
}

/// Merge the A and AAAA results. An authentication failure on either wins,
/// as it signals an attack; otherwise any address is a success.
fn addresses(results: [Result<Response, Error>; 2]) -> Result<Vec<IpAddr>, Error> {
    if results
        .iter()
        .any(|r| matches!(r, Err(Error::AuthenticationFailure)))
    {
        return Err(Error::AuthenticationFailure);
    }

    let mut ips = Vec::new();
    let mut error = None;
    for result in results {
        match result {
            Ok(response) => ips.extend(response.records().filter_map(|r| r.ip())),
            Err(e) => error = error.or(Some(e)),
        }
    }
    if ips.is_empty() {
        Err(error.unwrap_or(Error::NoRecord))
    } else {
        Ok(ips)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::Relay;
    use crate::crypto::CipherSuite;
    use crate::packet::build_query;
    use crate::testutil::{Behavior, MockServer, build_response, spawn_relay};
    use std::net::SocketAddr;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// A corrupt resolver is only given up on once every UDP attempt times out.
    const FAST: Timeouts = Timeouts {
        udp: Duration::from_millis(100),
        tcp: Duration::from_secs(1),
    };

    #[test]
    fn test_addresses_prioritizes_auth_failure_then_addresses() {
        let ip: [u8; 4] = rand::random();
        let query = build_query(
            &DomainName::new("a.example").unwrap(),
            RecordType::A,
            [0; 2],
            0,
        );
        let with_ip = || {
            Ok(Response::new(build_response(
                &query,
                &[(RecordType::A, 1, ip.to_vec())],
            )))
        };
        let empty = || Ok(Response::new(build_response(&query, &[])));
        let auth = || Err(Error::AuthenticationFailure);
        let net = || Err(Error::Network(std::io::ErrorKind::TimedOut.into()));

        assert!(matches!(
            addresses([with_ip(), auth()]),
            Err(Error::AuthenticationFailure)
        ));
        assert!(matches!(
            addresses([net(), auth()]),
            Err(Error::AuthenticationFailure)
        ));
        assert_eq!(addresses([net(), with_ip()]).unwrap(), [IpAddr::from(ip)]);
        assert!(matches!(
            addresses([empty(), net()]),
            Err(Error::Network(_))
        ));
        assert!(matches!(
            addresses([empty(), empty()]),
            Err(Error::NoRecord)
        ));
    }

    #[tokio::test]
    async fn test_lookup_and_query_reuse_sessions_and_cache() {
        for suite in [
            CipherSuite::XSalsa20Poly1305,
            CipherSuite::XChaCha20Poly1305,
        ] {
            let mock = MockServer::spawn(Behavior {
                suite,
                ..Behavior::default()
            })
            .await;
            let client = Client::new(vec![mock.resolver.clone()]);

            assert_eq!(client.lookup(&mock.domain).await.unwrap(), mock.ips);
            let queries = mock.log().query_nonces.len();

            let variant = format!("{}.", mock.domain.to_uppercase());
            assert_eq!(client.lookup(&variant).await.unwrap(), mock.ips);
            let aaaa = client.query(&variant, RecordType::AAAA).await.unwrap();
            assert!(aaaa.authenticated_data());
            assert!(aaaa.records().all(|r| r.rtype == RecordType::AAAA));
            assert_eq!(mock.log().query_nonces.len(), queries, "served from cache");

            let mx = client.query(&mock.domain, RecordType::MX).await.unwrap();
            assert_eq!((mx.rcode(), mx.records().count()), (0, 0));
            assert!(matches!(
                client.lookup("nx.example").await,
                Err(Error::NoRecord)
            ));
            assert_eq!(mock.log().cert_fetches, 1, "session reused");
        }
    }

    #[tokio::test]
    async fn test_local_names_never_reach_the_resolver() {
        let mock = MockServer::spawn(Behavior::default()).await;
        let pinned = IpAddr::from(rand::random::<[u8; 4]>());
        let client = Client::builder()
            .resolvers(vec![mock.resolver.clone()])
            .host(&mock.domain, [pinned])
            .unwrap()
            .build();

        assert_eq!(client.lookup(&mock.domain).await.unwrap(), [pinned]);
        assert_eq!(
            client.lookup("localhost").await.unwrap(),
            [
                IpAddr::from(Ipv4Addr::LOCALHOST),
                Ipv6Addr::LOCALHOST.into()
            ]
        );
        for name in ["printer.local", "router", "x.onion"] {
            assert!(
                matches!(client.lookup(name).await, Err(Error::LocalName)),
                "{name}"
            );
        }
        for name in [mock.domain.as_str(), "localhost", "x.home.arpa"] {
            assert!(
                matches!(
                    client.query(name, RecordType::A).await,
                    Err(Error::LocalName)
                ),
                "{name}"
            );
        }
        assert!(
            client.query("com", RecordType::NS).await.is_ok(),
            "dotless names can be queried"
        );
        assert!(matches!(
            Client::builder().host("a..b", []),
            Err(Error::InvalidDomain(_))
        ));
    }

    #[tokio::test]
    async fn test_relays_carry_all_traffic_but_never_to_their_own_ip() {
        let mock = MockServer::spawn(Behavior::default()).await;
        // A different loopback IP, so the relay is not on the resolver's IP.
        let relay = spawn_relay("127.0.0.2:0").await;
        let client = Client::builder()
            .resolvers(vec![mock.resolver.clone()])
            .relays(vec![Relay::new(relay.addr)])
            .timeouts(Timeouts::default())
            .build();
        assert_eq!(client.lookup(&mock.domain).await.unwrap(), mock.ips);
        assert_eq!(relay.forwarded(), 3, "certificate, A and AAAA");

        let same_ip = Relay::new(SocketAddr::new(mock.resolver.addr.ip(), 1));
        let client = Client::builder()
            .resolvers(vec![mock.resolver.clone()])
            .relays(vec![same_ip])
            .build();
        assert!(matches!(
            client.lookup(&mock.domain).await,
            Err(Error::AllResolversFailed(f)) if matches!(f.as_slice(), [(_, Error::Protocol(m))] if m.contains("relay"))
        ));
    }

    #[tokio::test]
    async fn test_cert_refresh_renews_and_survives_failed_refresh() {
        let mock = MockServer::spawn(Behavior::default()).await;
        let client = Client::builder()
            .resolvers(vec![mock.resolver.clone()])
            .cert_refresh(Duration::ZERO)
            .build();
        let nx = format!("nx.{}", mock.domain);

        assert!(matches!(client.lookup(&nx).await, Err(Error::NoRecord)));
        let fetches = mock.log().cert_fetches;
        assert!(matches!(client.lookup(&nx).await, Err(Error::NoRecord)));
        assert!(mock.log().cert_fetches > fetches, "refreshed");

        mock.refuse_certs();
        assert!(matches!(client.lookup(&nx).await, Err(Error::NoRecord)));
    }

    #[tokio::test]
    async fn test_concurrent_lookups_share_one_handshake() {
        let mock = MockServer::spawn(Behavior::default()).await;
        let client = Client::new(vec![mock.resolver.clone()]);
        let mut lookups = tokio::task::JoinSet::new();
        for i in 0..rand::random_range(2..8) {
            let client = client.clone();
            let domain = format!("{i}.{}", mock.domain);
            lookups.spawn(async move { client.lookup(&domain).await });
        }
        while let Some(result) = lookups.join_next().await {
            assert!(matches!(result.unwrap(), Err(Error::NoRecord)));
        }
        assert_eq!(mock.log().cert_fetches, 1);
    }

    #[tokio::test]
    async fn test_failure_is_reported_and_invalidates_sessions() {
        let mock = MockServer::spawn(Behavior {
            corrupt: true,
            ..Behavior::default()
        })
        .await;
        let client = Client::builder()
            .resolvers(vec![mock.resolver.clone()])
            .timeouts(FAST)
            .build();
        for _ in 0..2 {
            assert!(matches!(
                client.lookup(&mock.domain).await,
                Err(Error::AuthenticationFailure)
            ));
        }
        assert_eq!(mock.log().cert_fetches, 2);
    }

    #[tokio::test]
    async fn test_failover_drops_only_the_failed_session() {
        let good = MockServer::spawn(Behavior::default()).await;
        let bad = MockServer::spawn(Behavior {
            corrupt: true,
            domain: Some(good.domain.clone()),
            ..Behavior::default()
        })
        .await;
        let client = Client::builder()
            .resolvers(vec![bad.resolver.clone(), good.resolver.clone()])
            .timeouts(FAST)
            .build();
        assert_eq!(client.lookup(&good.domain).await.unwrap(), good.ips);

        // Sessions are tried from a random start, so `bad` may not be hit yet.
        while bad.log().query_nonces.is_empty() {
            client.query(&good.domain, RecordType::MX).await.unwrap();
        }
        let tried = bad.log().query_nonces.len();
        for _ in 0..rand::random_range(2..6) {
            client.query(&good.domain, RecordType::MX).await.unwrap();
        }
        assert_eq!(
            bad.log().query_nonces.len(),
            tried,
            "failed session skipped"
        );
        assert_eq!(good.log().cert_fetches, 1, "healthy session kept");
    }

    #[tokio::test]
    async fn test_server_failure_fails_over_without_invalidating() {
        let good = MockServer::spawn(Behavior::default()).await;
        let rcode = *[1, 2, 4, 5].get(rand::random_range(0..4)).unwrap();
        let bad = MockServer::spawn(Behavior {
            rcode,
            domain: Some(good.domain.clone()),
            ..Behavior::default()
        })
        .await;

        let alone = Client::new(vec![bad.resolver.clone()]);
        for _ in 0..2 {
            assert!(matches!(
                alone.lookup(&good.domain).await,
                Err(Error::ServerFailure(code)) if code == rcode
            ));
        }
        assert_eq!(bad.log().cert_fetches, 1, "session kept");

        let both = Client::new(vec![bad.resolver.clone(), good.resolver.clone()]);
        assert_eq!(both.lookup(&good.domain).await.unwrap(), good.ips);
    }

    #[tokio::test]
    async fn test_establish_and_input_errors() {
        // Bind then drop to get a port with nothing listening.
        let dead = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let mock = MockServer::spawn(Behavior::default()).await;
        let dead_resolver = Resolver {
            addr: dead,
            ..mock.resolver.clone()
        };

        let result = Client::new([dead_resolver]).lookup(&mock.domain).await;
        assert!(matches!(
            result,
            Err(Error::AllResolversFailed(f)) if matches!(f.as_slice(), [(addr, Error::Network(_))] if *addr == dead)
        ));

        let result = Client::new(Vec::new()).lookup(&mock.domain).await;
        assert!(matches!(result, Err(Error::AllResolversFailed(f)) if f.is_empty()));

        let result = Client::default().lookup("a..b").await;
        assert!(matches!(result, Err(Error::InvalidDomain(_))));
    }

    #[tokio::test]
    async fn test_require_relay_fails_closed_without_direct_fallback() {
        let mock = MockServer::spawn(Behavior::default()).await;

        // Empty relays + require_relay(true) must fail closed without contacting the resolver.
        let no_relays = Client::builder()
            .resolvers(vec![mock.resolver.clone()])
            .require_relay(true)
            .build();
        let err = no_relays.lookup(&mock.domain).await.unwrap_err();
        assert!(
            matches!(err, Error::Protocol(m) if m.contains("relay")),
            "unexpected error: {err}"
        );
        assert_eq!(
            mock.log().cert_fetches,
            0,
            "resolver must never be contacted directly"
        );
        let st = no_relays.status();
        assert!(!st.anonymized);
        assert!(st.active_relay.is_none());
        assert!(
            st.last_error
                .as_deref()
                .is_some_and(|m| m.contains("relay"))
        );

        // Same-IP relay + require_relay(true) must also fail closed without contacting the resolver.
        let same_ip = Relay::new(SocketAddr::new(mock.resolver.addr.ip(), 1));
        let same_ip_client = Client::builder()
            .resolvers(vec![mock.resolver.clone()])
            .relays(vec![same_ip])
            .require_relay(true)
            .build();
        let err = same_ip_client.refresh_cert(false).await.unwrap_err();
        assert!(
            matches!(err, Error::AllResolversFailed(ref f) if matches!(f.as_slice(), [(_, Error::Protocol(m))] if m.contains("relay"))),
            "unexpected error: {err}"
        );
        assert_eq!(mock.log().cert_fetches, 0);
        assert!(same_ip_client.status().last_error.is_some());

        // Valid relay on a distinct IP succeeds and marks the client anonymized.
        let relay = spawn_relay("127.0.0.2:0").await;
        let relayed = Client::builder()
            .resolvers(vec![mock.resolver.clone()])
            .relays(vec![Relay::new(relay.addr)])
            .require_relay(true)
            .build();
        assert_eq!(relayed.lookup(&mock.domain).await.unwrap(), mock.ips);
        assert_eq!(relay.forwarded(), 3);
        let st = relayed.status();
        assert!(st.anonymized);
        assert_eq!(st.active_relay, Some(relay.addr));
        assert_eq!(st.configured_relays, vec![relay.addr]);
        assert!(st.last_error.is_none());
    }

    #[tokio::test]
    async fn test_status_and_refresh_cert_lifecycle() {
        let mock = MockServer::spawn(Behavior {
            suite: CipherSuite::XSalsa20Poly1305,
            ..Behavior::default()
        })
        .await;
        let relay = spawn_relay("127.0.0.2:0").await;
        let client = Client::builder()
            .resolvers(vec![mock.resolver.clone()])
            .relays(vec![Relay::new(relay.addr)])
            .cert_refresh(Duration::from_secs(3600))
            .build();

        // Initial status before any handshake.
        let initial = client.status();
        assert_eq!(initial.provider_name, mock.resolver.provider_name);
        assert_eq!(initial.resolver_addr, mock.resolver.addr);
        assert!(!initial.anonymized);
        assert_eq!(initial.configured_relays, vec![relay.addr]);
        assert!(initial.active_relay.is_none());
        assert!(initial.cert_serial.is_none());
        assert!(initial.cipher_suite.is_none());
        assert!(initial.cert_ts_start.is_none());
        assert!(initial.cert_ts_end.is_none());
        assert!(initial.last_refreshed_unix.is_none());
        assert!(initial.last_error.is_none());

        // First refresh_cert(false) establishes a session and populates status.
        let after_first = client.refresh_cert(false).await.unwrap();
        assert_eq!(mock.log().cert_fetches, 1);
        assert!(after_first.anonymized);
        assert_eq!(after_first.active_relay, Some(relay.addr));
        assert!(after_first.cert_serial.is_some());
        assert_eq!(after_first.cipher_suite, Some("XSalsa20-Poly1305"));
        assert!(after_first.cert_ts_start.is_some());
        assert!(after_first.cert_ts_end.is_some());
        assert!(after_first.cert_ts_start.unwrap() < after_first.cert_ts_end.unwrap());
        assert!(after_first.last_refreshed_unix.is_some());
        assert!(after_first.last_error.is_none());

        // Second refresh_cert(false) is a no-op while > 900s remain and within cert_refresh.
        let cached = client.refresh_cert(false).await.unwrap();
        assert_eq!(mock.log().cert_fetches, 1, "no network I/O when fresh");
        assert_eq!(cached.cert_serial, after_first.cert_serial);

        // refresh_cert(true) forces a fresh certificate fetch.
        let forced = client.refresh_cert(true).await.unwrap();
        assert_eq!(mock.log().cert_fetches, 2, "force triggers cert fetch");
        assert!(forced.last_error.is_none());

        // Failed forced refresh records last_error while keeping existing session usable.
        mock.refuse_certs();
        assert!(client.refresh_cert(true).await.is_err());
        assert!(client.status().last_error.is_some());
        assert_eq!(
            client.lookup(&mock.domain).await.unwrap(),
            mock.ips,
            "existing valid session still works after failed refresh"
        );
    }

    #[tokio::test]
    async fn test_proactive_refresh_when_near_cert_expiry() {
        // Certificate with only 600s remaining (< 900s lead window) triggers proactive refresh.
        let mock = MockServer::spawn(Behavior {
            suite: CipherSuite::XChaCha20Poly1305,
            cert_ttl_secs: Some(600),
            ..Behavior::default()
        })
        .await;
        let client = Client::builder()
            .resolvers(vec![mock.resolver.clone()])
            .cert_refresh(Duration::from_secs(14_400))
            .build();

        let first = client.refresh_cert(false).await.unwrap();
        assert_eq!(mock.log().cert_fetches, 1);
        assert_eq!(first.cipher_suite, Some("XChaCha20-Poly1305"));
        assert!(!first.anonymized);

        // Even with force=false and long cert_refresh, < 900s remaining triggers a refresh.
        let _ = client.refresh_cert(false).await.unwrap();
        assert_eq!(mock.log().cert_fetches, 2);

        // And a query also triggers proactive refresh, surviving if certs are refused.
        mock.refuse_certs();
        assert_eq!(client.lookup(&mock.domain).await.unwrap(), mock.ips);
        assert_eq!(mock.log().cert_fetches, 3);
        assert!(client.status().last_error.is_some());
    }
}
