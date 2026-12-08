//! Native iterative recursive DNS resolver with optional local cryptographic DNSSEC validation.
//!
//! Backed by `hickory-resolver`'s `Recursor` (RFC 9156 strict QNAME minimization, RFC 8020
//! NXDOMAIN short-circuiting, RFC 4035 cryptographic validation via `ring` and the IANA root
//! trust anchor).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Record, RecordType};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::recursor::{
    DnssecConfig, DnssecPolicy, QNameMinimization, Recursor, RecursorError, RecursorOptions,
};

use crate::config::RecursorConfig;

/// Built-in IANA root server hints (`a..m.root-servers.net`, IPv4 + IPv6).
pub const IANA_ROOT_HINTS: [IpAddr; 26] = [
    // a.root-servers.net
    IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4)),
    IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0503, 0xba3e, 0, 0, 0, 0x0002, 0x0030,
    )),
    // b.root-servers.net
    IpAddr::V4(Ipv4Addr::new(170, 247, 170, 2)),
    IpAddr::V6(Ipv6Addr::new(0x2801, 0x01b8, 0x0010, 0, 0, 0, 0, 0x000b)),
    // c.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 33, 4, 12)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x0002, 0, 0, 0, 0, 0x000c)),
    // d.root-servers.net
    IpAddr::V4(Ipv4Addr::new(199, 7, 91, 13)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x002d, 0, 0, 0, 0, 0x000d)),
    // e.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 203, 230, 10)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x00a8, 0, 0, 0, 0, 0x000e)),
    // f.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 5, 5, 241)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x002f, 0, 0, 0, 0, 0x000f)),
    // g.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 112, 36, 4)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x0012, 0, 0, 0, 0, 0x0d0d)),
    // h.root-servers.net
    IpAddr::V4(Ipv4Addr::new(198, 97, 190, 53)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x0001, 0, 0, 0, 0, 0x0053)),
    // i.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 36, 148, 17)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x07fe, 0, 0, 0, 0, 0, 0x0053)),
    // j.root-servers.net
    IpAddr::V4(Ipv4Addr::new(192, 58, 128, 30)),
    IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0503, 0x0c27, 0, 0, 0, 0x0002, 0x0030,
    )),
    // k.root-servers.net
    IpAddr::V4(Ipv4Addr::new(193, 0, 14, 129)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x07fd, 0, 0, 0, 0, 0, 0x0001)),
    // l.root-servers.net
    IpAddr::V4(Ipv4Addr::new(199, 7, 83, 42)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0500, 0x009f, 0, 0, 0, 0, 0x0042)),
    // m.root-servers.net
    IpAddr::V4(Ipv4Addr::new(202, 12, 27, 33)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0dc3, 0, 0, 0, 0, 0, 0x0035)),
];

/// Parse A and AAAA root server IP addresses from a BIND-format `root.hints` file.
pub fn parse_root_hints(text: &str) -> Result<Vec<IpAddr>> {
    let mut addrs = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        // Standard BIND root.hints lines look like:
        //   A.ROOT-SERVERS.NET.  3600000  A     198.41.0.4
        //   A.ROOT-SERVERS.NET.  3600000  IN A  198.41.0.4
        //   A.ROOT-SERVERS.NET.  3600000  AAAA  2001:503:ba3e::2:30
        let rtype = tokens[tokens.len() - 2];
        let rdata = tokens[tokens.len() - 1];
        let ip = if rtype.eq_ignore_ascii_case("A") {
            rdata.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
        } else if rtype.eq_ignore_ascii_case("AAAA") {
            rdata.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
        } else {
            None
        };
        if let Some(ip) = ip
            && !addrs.contains(&ip)
        {
            addrs.push(ip);
        }
    }
    if addrs.is_empty() {
        bail!("root hints file contains no valid A or AAAA records");
    }
    Ok(addrs)
}

/// Native iterative recursive resolver with optional local DNSSEC validation.
pub struct LocalRecursor {
    /// Primary recursor (validating when `dnssec` is true, security-unaware when false).
    primary: Recursor<TokioRuntimeProvider>,
    /// Secondary non-validating recursor used for `CD=1` queries when `dnssec` is enabled.
    unchecked: Option<Recursor<TokioRuntimeProvider>>,
    dnssec: bool,
}

impl LocalRecursor {
    /// Construct a `LocalRecursor` from [`RecursorConfig`].
    pub fn new(cfg: &RecursorConfig) -> Result<Self> {
        let roots: Vec<IpAddr> = match &cfg.root_hints_file {
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading root hints {}", path.display()))?;
                parse_root_hints(&text)
                    .with_context(|| format!("parsing root hints {}", path.display()))?
            }
            None => IANA_ROOT_HINTS.to_vec(),
        };
        Self::with_roots(&roots, cfg, false)
    }

    /// Construct a `LocalRecursor` with explicit root server IPs.
    pub(crate) fn with_roots(
        roots: &[IpAddr],
        cfg: &RecursorConfig,
        allow_loopback: bool,
    ) -> Result<Self> {
        if roots.is_empty() {
            bail!("recursor requires at least one root hint address");
        }
        let mut opts = RecursorOptions {
            ns_cache_size: cfg.ns_cache_size.max(1),
            response_cache_size: cfg.record_cache_size.max(1) as u64,
            recursion_limit: cfg.max_recursion_depth.max(1),
            ns_recursion_limit: cfg.max_recursion_depth.max(1),
            qname_minimization: QNameMinimization::Strict,
            ..RecursorOptions::default()
        };
        if allow_loopback {
            opts.allow_server.push("127.0.0.0/8".parse().unwrap());
            opts.allow_server.push("::1/128".parse().unwrap());
        }

        let provider = TokioRuntimeProvider::default();
        if cfg.dnssec {
            let primary = Recursor::new(
                roots,
                DnssecPolicy::ValidateWithStaticKey(DnssecConfig::default()),
                None,
                opts.clone(),
                provider.clone(),
            )
            .map_err(|e| anyhow!("initializing validating recursor: {e}"))?;
            let unchecked = Recursor::new(
                roots,
                DnssecPolicy::ValidationDisabled,
                None,
                opts,
                provider,
            )
            .map_err(|e| anyhow!("initializing unchecked recursor: {e}"))?;
            Ok(Self {
                primary,
                unchecked: Some(unchecked),
                dnssec: true,
            })
        } else {
            let primary = Recursor::new(roots, DnssecPolicy::SecurityUnaware, None, opts, provider)
                .map_err(|e| anyhow!("initializing recursor: {e}"))?;
            Ok(Self {
                primary,
                unchecked: None,
                dnssec: false,
            })
        }
    }

    /// Whether cryptographic DNSSEC validation is enabled.
    pub fn is_validating(&self) -> bool {
        self.dnssec
    }

    /// Execute an iterative recursive lookup bounded by `timeout`.
    ///
    /// Returns a standard `Message` with `AD=1` ONLY when cryptographically validated (and
    /// `SERVFAIL` on bogus DNSSEC unless `cd == true`).
    pub async fn query(
        &self,
        q: &Query,
        dnssec_ok: bool,
        cd: bool,
        timeout: Duration,
    ) -> Result<Message> {
        let mut query = q.clone();
        if !query.name.is_fqdn() {
            query.name.set_fqdn(true);
        }

        let (rec, validating) = if self.dnssec && cd {
            (self.unchecked.as_ref().unwrap_or(&self.primary), false)
        } else {
            (&self.primary, self.dnssec)
        };

        let res = tokio::time::timeout(
            timeout,
            rec.resolve(query.clone(), Instant::now(), dnssec_ok),
        )
        .await
        .map_err(|_| anyhow!("recursive query timed out after {} ms", timeout.as_millis()))?;

        match res {
            Ok(mut msg) => Ok(finalize_positive(&query, &mut msg, validating, cd)),
            Err(RecursorError::Negative(auth)) => {
                let rcode = if auth.is_nx_domain() {
                    ResponseCode::NXDomain
                } else {
                    ResponseCode::NoError
                };
                Ok(build_negative_response(
                    &query,
                    rcode,
                    auth.soa.map(|s| s.into_record_of_rdata()),
                    auth.authorities.as_deref(),
                    validating,
                    dnssec_ok,
                    cd,
                ))
            }
            Err(RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(nr)))) => {
                Ok(build_negative_response(
                    &query,
                    nr.response_code,
                    nr.soa.map(|s| s.into_record_of_rdata()),
                    nr.authorities.as_deref(),
                    validating,
                    dnssec_ok,
                    cd,
                ))
            }
            Err(RecursorError::Net(NetError::Dns(DnsError::Nsec {
                response, proof, ..
            }))) => {
                if validating && proof.is_bogus() {
                    return Ok(empty_response(&query, ResponseCode::ServFail, cd));
                }
                let mut msg = response.into_message();
                if msg.queries.is_empty() {
                    msg.add_query(query);
                }
                msg.metadata.authoritative = false;
                msg.metadata.recursion_available = true;
                msg.metadata.checking_disabled = cd;
                msg.metadata.authentic_data = validating && proof.is_secure();
                if !dnssec_ok {
                    strip_dnssec_records(&mut msg.authorities);
                }
                Ok(msg)
            }
            Err(RecursorError::Net(NetError::Dns(DnsError::DnssecBogus))) => {
                Ok(empty_response(&query, ResponseCode::ServFail, cd))
            }
            Err(RecursorError::Net(NetError::Dns(DnsError::ResponseCode(rc))))
                if rc != ResponseCode::ServFail =>
            {
                Ok(empty_response(&query, rc, cd))
            }
            Err(e) => Err(anyhow!("recursive resolution failed: {e}")),
        }
    }
}

fn empty_response(q: &Query, rcode: ResponseCode, cd: bool) -> Message {
    let mut msg = Message::response(0, OpCode::Query);
    msg.metadata.response_code = rcode;
    msg.metadata.recursion_desired = true;
    msg.metadata.recursion_available = true;
    msg.metadata.checking_disabled = cd;
    msg.metadata.authentic_data = false;
    msg.add_query(q.clone());
    msg
}

fn finalize_positive(q: &Query, msg: &mut Message, validating: bool, cd: bool) -> Message {
    if validating {
        let any_bogus = msg
            .answers
            .iter()
            .chain(&msg.authorities)
            .any(|r| r.proof.is_bogus());
        if any_bogus {
            return empty_response(q, ResponseCode::ServFail, cd);
        }
        let verified = if !msg.answers.is_empty() {
            msg.answers.iter().all(|r| r.proof.is_secure())
                && msg.authorities.iter().all(|r| r.proof.is_secure())
        } else {
            !msg.authorities.is_empty() && msg.authorities.iter().all(|r| r.proof.is_secure())
        };
        msg.metadata.authentic_data = verified;
    } else {
        msg.metadata.authentic_data = false;
    }
    if msg.queries.is_empty() {
        msg.add_query(q.clone());
    }
    msg.metadata.authoritative = false;
    msg.metadata.recursion_available = true;
    msg.metadata.checking_disabled = cd;
    msg.clone()
}

fn build_negative_response(
    q: &Query,
    rcode: ResponseCode,
    soa: Option<Record>,
    authorities: Option<&[Record]>,
    validating: bool,
    dnssec_ok: bool,
    cd: bool,
) -> Message {
    let mut auths = Vec::new();
    let has_soa_in_auth =
        authorities.is_some_and(|list| list.iter().any(|r| r.record_type() == RecordType::SOA));
    if let Some(soa) = soa
        && !has_soa_in_auth
    {
        auths.push(soa);
    }
    if let Some(list) = authorities {
        auths.extend(list.iter().cloned());
    }

    let authentic_data = if validating {
        if auths.iter().any(|r| r.proof.is_bogus()) {
            return empty_response(q, ResponseCode::ServFail, cd);
        }
        !auths.is_empty() && auths.iter().all(|r| r.proof.is_secure())
    } else {
        false
    };

    if !dnssec_ok {
        strip_dnssec_records(&mut auths);
    }

    let mut msg = empty_response(q, rcode, cd);
    msg.metadata.authentic_data = authentic_data;
    msg.authorities = auths;
    msg
}

fn strip_dnssec_records(records: &mut Vec<Record>) {
    records.retain(|r| {
        !matches!(
            r.record_type(),
            RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
        )
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::dnssec::Proof;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData};

    #[test]
    fn builtin_root_hints_has_all_13_roots_v4_and_v6() {
        assert_eq!(IANA_ROOT_HINTS.len(), 26);
        let v4 = IANA_ROOT_HINTS.iter().filter(|ip| ip.is_ipv4()).count();
        let v6 = IANA_ROOT_HINTS.iter().filter(|ip| ip.is_ipv6()).count();
        assert_eq!(v4, 13);
        assert_eq!(v6, 13);
    }

    #[test]
    fn parse_bind_root_hints_format() {
        let sample = r#"
; Root hints sample
.                        3600000      NS    A.ROOT-SERVERS.NET.
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4
A.ROOT-SERVERS.NET.      3600000      AAAA  2001:503:ba3e::2:30
B.ROOT-SERVERS.NET.      3600000      IN A  170.247.170.2 ; inline comment
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4
"#;
        let ips = parse_root_hints(sample).unwrap();
        assert_eq!(
            ips,
            vec![
                "198.41.0.4".parse::<IpAddr>().unwrap(),
                "2001:503:ba3e::2:30".parse::<IpAddr>().unwrap(),
                "170.247.170.2".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(parse_root_hints("; only comments\n. 3600 NS a.root.\n").is_err());
    }

    #[test]
    fn construct_recursor_validating_and_non_validating() {
        let cfg_sec = RecursorConfig::default();
        let rec_sec = LocalRecursor::new(&cfg_sec).unwrap();
        assert!(rec_sec.is_validating());
        assert!(rec_sec.primary.is_validating());
        assert!(rec_sec.unchecked.is_some());

        let cfg_plain = RecursorConfig {
            dnssec: false,
            ..RecursorConfig::default()
        };
        let rec_plain = LocalRecursor::new(&cfg_plain).unwrap();
        assert!(!rec_plain.is_validating());
        assert!(!rec_plain.primary.is_validating());
        assert!(rec_plain.unchecked.is_none());
    }

    #[test]
    fn finalize_positive_enforces_ad_and_bogus_servfail() {
        let q = Query::query(Name::from_ascii("example.test.").unwrap(), RecordType::A);

        // Secure proof -> AD=1
        let mut secure_rec = Record::from_rdata(
            q.name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        );
        secure_rec.proof = Proof::Secure;
        let mut msg = Message::response(1, OpCode::Query);
        msg.add_answer(secure_rec);
        let out = finalize_positive(&q, &mut msg, true, false);
        assert_eq!(out.metadata.response_code, ResponseCode::NoError);
        assert!(out.metadata.authentic_data);

        // Insecure proof -> AD=0, still NOERROR
        msg.answers[0].proof = Proof::Insecure;
        let out_insec = finalize_positive(&q, &mut msg, true, false);
        assert_eq!(out_insec.metadata.response_code, ResponseCode::NoError);
        assert!(!out_insec.metadata.authentic_data);

        // Bogus proof -> SERVFAIL, AD=0
        msg.answers[0].proof = Proof::Bogus;
        let out_bogus = finalize_positive(&q, &mut msg, true, false);
        assert_eq!(out_bogus.metadata.response_code, ResponseCode::ServFail);
        assert!(!out_bogus.metadata.authentic_data);
        assert!(out_bogus.answers.is_empty());

        // CD=1 (validating=false) -> passes through with AD=0
        let out_cd = finalize_positive(&q, &mut msg, false, true);
        assert_eq!(out_cd.metadata.response_code, ResponseCode::NoError);
        assert!(!out_cd.metadata.authentic_data);
        assert!(out_cd.metadata.checking_disabled);
        assert_eq!(out_cd.answers.len(), 1);
    }
}
