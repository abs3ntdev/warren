//! On-demand DNS probes. Direct targets bypass routing, cache and the upstream scoreboard.
//! A this-node target queries the normal DNS listener, so its normal pipeline still applies.
//! GET metadata is safe for read principals. The router must require admin for POST.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, Record, RecordType};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::{ApiError, ApiResponse, ApiResult, AppState, ok};
use warren_config::Config;
use warren_upstream::Upstream;

const TYPES: &[&str] = &[
    "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA", "HTTPS", "SVCB", "DNSKEY",
    "DS", "NAPTR", "TLSA",
];
const MAX_BODY: usize = 4096;
const MAX_RECORDS: usize = 512;
const MAX_RESPONSE: usize = 256 * 1024;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsQuery {
    /// DNS name, including service-label underscores, or '.' for the DNS root.
    pub name: String,
    pub record_type: String,
    /// Literal UDP/TCP/DoT endpoint or an exact configured target from metadata.
    pub target: String,
    /// Per-probe deadline, default 3000ms, maximum 10000ms.
    pub timeout_ms: Option<u64>,
}

fn safe_addr(addr: SocketAddr) -> bool {
    addr.port() != 0
        && !addr.ip().is_unspecified()
        && !addr.ip().is_multicast()
        && addr.ip() != IpAddr::V4(Ipv4Addr::BROADCAST)
        && match addr.ip() {
            // Do not let mapped IPv6 bypass the IPv4 address policy.
            IpAddr::V6(ip) => ip.to_ipv4_mapped().is_none_or(|v| {
                !v.is_unspecified() && !v.is_multicast() && v != Ipv4Addr::BROADCAST
            }),
            _ => true,
        }
}

fn targets(cfg: &Config, listeners: &[SocketAddr]) -> Vec<Value> {
    let mut result = Vec::new();
    let recursive = cfg.upstream.mode == warren_config::UpstreamMode::Recursive;
    let groups = std::iter::once((
        "upstream".to_string(),
        "Configured upstream".to_string(),
        &cfg.upstream.servers,
    ))
    .chain(std::iter::once((
        "fallback".to_string(),
        "Fallback upstream".to_string(),
        &cfg.upstream.fallback_servers,
    )))
    .chain(cfg.forwarders.iter().enumerate().map(|(i, f)| {
        (
            format!("forwarder-{i}"),
            format!("Forwarder for {}", f.zone),
            &f.servers,
        )
    }));
    for (group, label, servers) in groups {
        let inactive = recursive && group == "upstream";
        for (i, target) in servers.iter().enumerate() {
            if let Ok(up) = Upstream::parse(target)
                && up.literal_addr().is_none_or(safe_addr)
            {
                // Keep the configured stamp, hostname, port, resource and identity together.
                let target = if target.contains("://") {
                    target.clone()
                } else {
                    up.label()
                };
                if target.len() <= 512 {
                    let entry_label = if inactive {
                        format!("{label} {} (inactive in recursive mode)", i + 1)
                    } else {
                        format!("{label} {}", i + 1)
                    };
                    result.push(json!({"id": format!("{group}-{i}"), "label": entry_label, "target": target}));
                }
            }
        }
    }
    for (i, addr) in listeners.iter().enumerate() {
        let mut addr = *addr;
        if addr.ip().is_unspecified() {
            addr.set_ip(if addr.is_ipv4() {
                "127.0.0.1".parse().unwrap()
            } else {
                "::1".parse().unwrap()
            });
        }
        if safe_addr(addr) {
            for scheme in ["udp", "tcp"] {
                let label = if recursive {
                    format!("This node (recursive, {scheme})")
                } else {
                    format!("This node ({scheme})")
                };
                result.push(json!({"id": format!("local-{i}-{scheme}"), "label": label, "target": format!("{scheme}://{addr}")}));
            }
        }
    }
    result
}

pub fn metadata(state: &AppState) -> ApiResult<ApiResponse> {
    ok(
        json!({"targets": targets(&state.cfg(), &state.server.dns_addrs), "types": TYPES, "max_timeout_ms": 10000,
        "max_concurrency": 8, "query_requires_admin": true,
        "note": "Configured and custom resolver probes bypass warren routing, blocking and cache. This node targets query the normal listener and do use its routing, blocking and cache. UDP may retry over TCP when truncated."}),
    )
}

fn validate(
    req: &DnsQuery,
    cfg: &Config,
    listeners: &[SocketAddr],
) -> ApiResult<(Upstream, Name, RecordType, u64)> {
    let input = req.name.strip_suffix('.').unwrap_or(&req.name);
    if req.name != "."
        && (input.is_empty()
            || input.len() > 253
            || input.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            }))
    {
        return Err(ApiError::bad_request(
            "name must be an ASCII DNS name or '.' for the DNS root (maximum 253 bytes), not a URL or wildcard",
        ));
    }
    let name = Name::from_ascii(format!("{input}."))
        .map_err(|_| ApiError::bad_request("invalid DNS name"))?;
    let kind = req.record_type.to_ascii_uppercase();
    if !TYPES.contains(&kind.as_str()) {
        return Err(ApiError::bad_request("unsupported DNS record type"));
    }
    let kind = kind
        .parse::<RecordType>()
        .map_err(|_| ApiError::bad_request("invalid DNS record type"))?;
    let timeout = req.timeout_ms.unwrap_or(3000);
    if !(1..=10000).contains(&timeout) {
        return Err(ApiError::bad_request(
            "timeout_ms must be between 1 and 10000",
        ));
    }
    if req.target.len() > 512 {
        return Err(ApiError::bad_request("target exceeds 512 bytes"));
    }
    let advertised = targets(cfg, listeners);
    let exact = advertised
        .iter()
        .any(|t| t["target"].as_str() == Some(req.target.as_str()));
    let custom_scheme = ["udp://", "tcp://", "tls://"]
        .iter()
        .any(|s| req.target.starts_with(s));
    if !exact && !custom_scheme {
        return Err(ApiError::bad_request(
            "target must be an exact configured endpoint or a literal UDP/TCP/DoT address",
        ));
    }
    let up = Upstream::parse_with_dnscrypt(
        &req.target,
        &cfg.upstream.bootstrap_servers,
        &cfg.upstream.dnscrypt,
        cfg.upstream.timeout_ms,
    )
    .map_err(|_| ApiError::bad_request("invalid DNS endpoint"))?;
    if up.literal_addr().is_some_and(|addr| !safe_addr(addr)) {
        return Err(ApiError::bad_request(
            "unspecified, multicast, broadcast and zero-port targets are not allowed",
        ));
    }
    if !exact && let Upstream::Tls { sni, .. } = &up {
        // Require a DNS certificate identity, never disable verification or resolve this name.
        if sni.len() > 253
            || sni.parse::<IpAddr>().is_ok()
            || sni.split('.').any(|s| {
                s.is_empty()
                    || s.len() > 63
                    || s.starts_with('-')
                    || s.ends_with('-')
                    || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Err(ApiError::bad_request(
                "DoT requires a valid DNS certificate server name after #",
            ));
        }
    }
    if !exact
        && !matches!(&up, Upstream::Udp(a) | Upstream::Tcp(a) if a.port() == 53)
        && !matches!(&up, Upstream::Tls {addr, ..} if addr.port() == 853)
    {
        return Err(ApiError::bad_request(
            "custom targets must use DNS port 53 or DoT port 853, unless the exact endpoint is configured",
        ));
    }
    Ok((up, name, kind, timeout))
}

fn records(records: &[Record]) -> Vec<Value> {
    records
        .iter()
        .map(|r| {
            json!({"name": r.name.to_string(), "record_type": r.record_type().to_string(),
        "class": r.dns_class.to_string(), "ttl": r.ttl, "data": r.data.to_string()})
        })
        .collect()
}

/// Uses the existing upstream transport directly. This-node addresses query the normal listener.
pub async fn query(state: &AppState, body: &[u8]) -> ApiResult<ApiResponse> {
    if body.len() > MAX_BODY {
        return Err(ApiError::new(
            413,
            "payload_too_large",
            "DNS diagnostic body exceeds 4096 bytes",
        ));
    }
    let req: DnsQuery = serde_json::from_slice(body)
        .map_err(|e| ApiError::bad_request(format!("invalid diagnostic request: {e}")))?;
    let (up, name, kind, timeout) = validate(&req, &state.cfg(), &state.server.dns_addrs)?;
    static SLOTS: OnceLock<Semaphore> = OnceLock::new();
    let _permit = SLOTS
        .get_or_init(|| Semaphore::new(8))
        .try_acquire()
        .map_err(|_| {
            ApiError::new(
                429,
                "diagnostics_busy",
                "All diagnostic slots are busy. Try again after a query finishes.",
            )
        })?;
    let mut request = Message::query();
    request.metadata.id = (warren_upstream::score::rand_f64() * 65535.0) as u16;
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(name.clone(), kind));
    let start = Instant::now();
    let result = tokio::time::timeout(Duration::from_millis(timeout), up.query(&request)).await;
    let local_target = targets(&state.cfg(), &state.server.dns_addrs)
        .iter()
        .any(|target| {
            target["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("local-"))
                && target["target"].as_str() == Some(up.label().as_str())
        });
    let scope_note = if local_target {
        "This node listener: routing, blocking and cache apply"
    } else {
        "Direct resolver probe: warren routing, blocking and cache bypassed"
    };
    let mut output = json!({"name": name.to_string(), "record_type": kind.to_string(), "target": up.label(),
        "elapsed_ms": start.elapsed().as_secs_f64() * 1000.0, "timeout_ms": timeout,
        "transport_note": format!("{scope_note}. {}", match up { Upstream::Udp(_) => "UDP, with TCP fallback on truncated replies", Upstream::Tcp(_) => "TCP", Upstream::Tls { .. } => "DoT, certificate verification required", Upstream::Https { .. } => "DoH, certificate verification required", _ => "Using the configured DNS transport and identity" }),
        "ok": false, "error": null, "rcode": null, "flags": null, "answer": [], "authority": [], "additional": []});
    match result {
        Err(_) => {
            output["error"] = json!({"code": "timeout", "message": format!("No complete DNS response within {timeout}ms")})
        }
        Ok(Err(e)) if e.is::<warren_upstream::InvalidResponse>() => {
            output["error"] = json!({"code": "invalid_response", "message": format!("{e:#}")})
        }
        Ok(Err(e)) => {
            output["error"] = json!({"code": "query_failed", "message": format!("{e:#}")})
        }
        Ok(Ok(response)) => {
            if response.metadata.message_type != MessageType::Response
                || response.metadata.op_code != OpCode::Query
                || response.queries != request.queries
            {
                output["error"] = json!({"code": "invalid_response", "message": "Response question or header does not match the query"});
            } else if response.answers.len()
                + response.authorities.len()
                + response.additionals.len()
                > MAX_RECORDS
            {
                output["error"] = json!({"code": "response_too_large", "message": "Response exceeds 512 records"});
            } else {
                output["ok"] = json!(true);
                output["rcode"] =
                    json!(format!("{:?}", response.metadata.response_code).to_ascii_uppercase());
                output["flags"] = json!({"aa": response.metadata.authoritative, "tc": response.metadata.truncation,
                    "rd": response.metadata.recursion_desired, "ra": response.metadata.recursion_available,
                    "ad": response.metadata.authentic_data, "cd": response.metadata.checking_disabled});
                output["answer"] = json!(records(&response.answers));
                output["authority"] = json!(records(&response.authorities));
                output["additional"] = json!(records(&response.additionals));
                output["edns"] = json!(response.edns.as_ref().map(|e| format!("{e:?}")));
                if output.to_string().len() > MAX_RESPONSE {
                    return Err(ApiError::new(
                        502,
                        "response_too_large",
                        "Diagnostic response exceeds 256 KiB",
                    ));
                }
            }
        }
    }
    ok(output)
}
