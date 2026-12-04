//! Explicit literal-only resolver. Never reads resolv.conf or the hosts file.
use anyhow::{Context, Result, ensure};
use hickory_resolver::{
    TokioResolver,
    config::{
        LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig, ServerOrderingStrategy,
    },
    net::runtime::TokioRuntimeProvider,
};
use std::{
    net::SocketAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[derive(Clone, Default, Debug)]
pub struct Bootstrap {
    servers: Arc<[SocketAddr]>,
    state: Arc<State>,
}
#[derive(Default)]
struct State {
    resolver: OnceLock<TokioResolver>,
    turn: AtomicUsize,
}
impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BootstrapState")
    }
}
impl PartialEq for Bootstrap {
    fn eq(&self, other: &Self) -> bool {
        self.servers == other.servers
    }
}
impl Eq for Bootstrap {}

fn safe(a: SocketAddr) -> bool {
    let ip = a.ip().to_canonical();
    a.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != std::net::Ipv4Addr::BROADCAST
}

pub(crate) fn server(s: &str) -> Result<SocketAddr> {
    let a = super::parse_addr(s.strip_prefix("udp://").unwrap_or(s), 53)
        .context("bootstrap server must be a literal IP[:port]")?;
    ensure!(safe(a), "invalid bootstrap destination {a}");
    Ok(a)
}
impl Bootstrap {
    pub(super) fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }
    pub(crate) fn new(servers: &[String]) -> Result<Self> {
        ensure!(
            !servers.is_empty(),
            "hostname upstream requires upstream.bootstrap_servers"
        );
        Ok(Self {
            servers: servers
                .iter()
                .map(|s| server(s))
                .collect::<Result<Vec<_>>>()?
                .into(),
            ..Default::default()
        })
    }
    fn build(&self) -> Result<TokioResolver> {
        ensure!(
            !self.servers.is_empty(),
            "hostname upstream requires upstream.bootstrap_servers"
        );
        let cfg = ResolverConfig::from_name_servers(
            self.servers
                .iter()
                .map(|s| {
                    let mut ns = NameServerConfig::udp_and_tcp(s.ip());
                    for c in &mut ns.connections {
                        c.port = s.port();
                    }
                    ns
                })
                .collect(),
        );
        let mut builder = TokioResolver::builder_with_config(cfg, TokioRuntimeProvider::default());
        let o = builder.options_mut();
        o.use_hosts_file = ResolveHosts::Never;
        o.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        o.cache_size = 64;
        o.positive_max_ttl = Some(Duration::from_secs(3600));
        o.negative_max_ttl = Some(Duration::from_secs(30));
        o.server_ordering_strategy = ServerOrderingStrategy::RoundRobin;
        o.timeout = Duration::from_millis(700);
        o.attempts = 2;
        Ok(builder.build()?)
    }
    pub(super) async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if self.state.resolver.get().is_none() {
            let _ = self.state.resolver.set(self.build()?);
        }
        let found = self
            .state
            .resolver
            .get()
            .expect("initialized")
            .lookup_ip(format!("{host}."))
            .await?;
        let mut addrs: Vec<_> = found
            .iter()
            .map(|ip| SocketAddr::new(ip, port))
            .filter(|a| safe(*a))
            .take(32)
            .collect();
        let n = addrs.len();
        ensure!(n > 0, "no addresses for {host}");
        addrs.rotate_left(self.state.turn.fetch_add(1, Ordering::Relaxed) % n);
        Ok(addrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Message,
        rr::{RData, Record, RecordType, rdata::A},
    };
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn loopback_bootstrap_rotates_cached_addresses_and_obeys_ttl() -> Result<()> {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        let bootstrap = Bootstrap::new(&[sock.local_addr()?.to_string()])?;
        let reads = Arc::new(AtomicUsize::new(0));
        let counter = reads.clone();
        let server = tokio::spawn(async move {
            let mut wire = [0; 4096];
            loop {
                let (n, peer) = sock.recv_from(&mut wire).await.unwrap();
                let req = Message::from_vec(&wire[..n]).unwrap();
                let question = req.queries[0].clone();
                let mut resp = req.into_response();
                resp.metadata.recursion_available = true;
                if question.query_type == RecordType::A {
                    let call = counter.fetch_add(1, Ordering::Relaxed) as u8;
                    for last in [1, 2] {
                        resp.add_answer(Record::from_rdata(
                            question.name.clone(),
                            1,
                            RData::A(A([192, 0, 2, last + call * 2].into())),
                        ));
                    }
                }
                sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
            }
        });
        let first = bootstrap.resolve("dns.bootstrap-fixture.net", 853).await?;
        let second = bootstrap.resolve("dns.bootstrap-fixture.net", 853).await?;
        assert_eq!(first.len(), 2);
        assert_eq!(first[0], second[1]);
        assert_eq!(first[1], second[0]);
        assert_eq!(reads.load(Ordering::Relaxed), 1);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let refreshed = bootstrap.resolve("dns.bootstrap-fixture.net", 853).await?;
        assert!(refreshed.iter().all(|a| !first.contains(a)));
        server.abort();
        Ok(())
    }
}
