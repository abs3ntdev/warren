//! [`ClientBuilder`]: every [`Client`] setting in one place.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::packet::DomainName;
use crate::{Client, DEFAULT_RESOLVERS, Error, Relay, Resolver, Timeouts};

/// How often certificates are re-fetched by default, as in `dnscrypt-proxy`.
const DEFAULT_CERT_REFRESH: Duration = Duration::from_secs(4 * 60 * 60);

/// Configures a [`Client`]. Created with [`Client::builder`].
///
/// ```
/// use dnscrypt::{Client, Relay, Resolver, Timeouts};
/// use std::time::Duration;
///
/// # fn main() -> Result<(), dnscrypt::Error> {
/// let client = Client::builder()
///     .resolvers(vec![Resolver::from_stamp(
///         "sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0",
///     )?])
///     .relays(vec![Relay::from_stamp("sdns://gQ4xMzcuNzQuMjIzLjIzNA")?])
///     .cert_refresh(Duration::from_secs(3600))
///     .host("nas.lan", ["192.168.1.10".parse().unwrap()])?
///     .build();
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
#[must_use]
pub struct ClientBuilder {
    pub(crate) resolvers: Arc<[Resolver]>,
    pub(crate) relays: Arc<[Relay]>,
    pub(crate) require_relay: bool,
    pub(crate) timeouts: Timeouts,
    pub(crate) cert_refresh: Duration,
    pub(crate) hosts: HashMap<DomainName, Vec<IpAddr>>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self {
            resolvers: DEFAULT_RESOLVERS.into(),
            relays: Arc::new([]),
            require_relay: false,
            timeouts: Timeouts::default(),
            cert_refresh: DEFAULT_CERT_REFRESH,
            hosts: HashMap::new(),
        }
    }
}

impl ClientBuilder {
    /// Resolvers to use instead of [`DEFAULT_RESOLVERS`].
    ///
    /// Accepts a `&'static [Resolver]`, a `Vec<Resolver>`, an array, or an
    /// `Arc<[Resolver]>`.
    pub fn resolvers(mut self, resolvers: impl Into<Arc<[Resolver]>>) -> Self {
        self.resolvers = resolvers.into();
        self
    }

    /// Route all traffic through Anonymized `DNSCrypt` relays. Default: none.
    ///
    /// Each session uses a random relay whose IP differs from its resolver's.
    /// Once relays are set, resolvers are never contacted directly: a
    /// resolver with no usable relay fails instead.
    pub fn relays(mut self, relays: impl Into<Arc<[Relay]>>) -> Self {
        self.relays = relays.into();
        self
    }

    /// Require every resolver connection to go through an Anonymized `DNSCrypt`
    /// relay. Default: `false`.
    ///
    /// When `true`, establishing a session fails instead of falling back to a
    /// direct connection if no relays are configured or if no relay has an IP
    /// different from the resolver's IP.
    pub const fn require_relay(mut self, require: bool) -> Self {
        self.require_relay = require;
        self
    }

    /// Network timeouts. Default: [`Timeouts::default`].
    pub const fn timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Re-fetch certificates and renew session keys at least this often, so
    /// that rotated or revoked resolver keys are picked up before they
    /// expire. Default: 4 hours.
    ///
    /// If a refresh fails while the current certificates are still valid,
    /// they keep being used until the next attempt.
    pub const fn cert_refresh(mut self, interval: Duration) -> Self {
        self.cert_refresh = interval;
        self
    }

    /// Answer [`Client::lookup`] for exactly `name` with `ips`, like an
    /// `/etc/hosts` entry. The name is never sent to a resolver, and
    /// [`Client::query`] refuses it with [`Error::LocalName`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidDomain`] if `name` is not a valid DNS name.
    pub fn host(
        mut self,
        name: &str,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> Result<Self, Error> {
        self.hosts
            .insert(DomainName::new(name)?, ips.into_iter().collect());
        Ok(self)
    }

    /// Build the client. No network traffic happens until the first query.
    #[must_use]
    pub fn build(self) -> Client {
        Client::from_builder(self)
    }
}
