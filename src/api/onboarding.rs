//! "Connect a device": encrypted-DNS endpoints derived from the running config, Apple
//! `.mobileconfig` profiles (optionally CMS-signed with the server's TLS certificate), short-lived
//! download tokens for QR codes, and a per-client "are queries arriving, over which protocol" check.
//!
//! Nothing here runs per query. Encrypted listeners call [`seen`] once per *connection* (DoT/DoH
//! TCP accept, DoQ connection), which updates a small bounded table; plain UDP/TCP activity comes
//! from the query-log plugin (`client_summary`) when one is configured.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{ApiError, ApiResponse, ApiResult, AppState, RawBody, ok};
use crate::config::Config;
use crate::metrics::Transport;

pub const MOBILECONFIG_TYPE: &str = "application/x-apple-aspen-config";
/// Download tokens live this long.
pub const TOKEN_TTL: Duration = Duration::from_secs(600);
const MAX_TOKENS: usize = 64;
const MAX_SEEN: usize = 4096;

// ---------------------------------------------------------------------------
// Endpoints

/// `GET /onboarding`: everything a client needs to point at this server.
#[derive(Debug, Serialize, JsonSchema)]
pub struct Endpoints {
    /// TLS hostname (first non-wildcard `server.tls.acme.domains`, else the certificate's first DNS SAN).
    /// `None` when encrypted DNS is not configured.
    pub hostname: Option<String>,
    /// `https://<hostname>[:port]<doh_path>` from the first `doh_listen`.
    pub doh_url: Option<String>,
    /// DoT `hostname:port` from the first `dot_listen` (Android Private DNS needs port 853).
    pub dot: Option<HostPort>,
    /// DoQ `hostname:port` from the first `doq_listen`.
    pub doq: Option<HostPort>,
    /// Plain DNS addresses: `api.advertise_addresses`, else the non-wildcard `server.listen` IPs.
    pub plain: Vec<String>,
    /// Whether `server.listen` binds a wildcard and no `api.advertise_addresses` are set (plain list may be empty).
    pub plain_wildcard: bool,
    /// A certificate + key usable to sign `.mobileconfig` profiles is loaded.
    pub can_sign: bool,
    /// Query-log plugin present (plain UDP/TCP activity in `/onboarding/check`).
    pub querylog: bool,
}

#[derive(Debug, Clone, Serialize, JsonSchema, PartialEq)]
pub struct HostPort {
    pub host: String,
    pub port: u16,
}

fn tls_hostname(cfg: &Config) -> Option<String> {
    let tls = cfg.server.tls.as_ref()?;
    if let Some(a) = &tls.acme
        && let Some(d) = a
            .domains
            .iter()
            .find(|d| !d.starts_with("*."))
            .or(a.domains.first())
    {
        return Some(d.trim_start_matches("*.").to_string());
    }
    let pem = std::fs::read(tls.cert_file.as_ref()?).ok()?;
    let der = rustls::pki_types::pem::PemObject::pem_slice_iter(&pem)
        .next()?
        .ok()?;
    let der: rustls::pki_types::CertificateDer = der;
    let (_, c) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    let san = c.subject_alternative_name().ok()??;
    san.value.general_names.iter().find_map(|g| match g {
        x509_parser::extensions::GeneralName::DNSName(n) if !n.starts_with("*.") => {
            Some(n.to_string())
        }
        _ => None,
    })
}

pub async fn endpoints(state: &AppState) -> ApiResult<Endpoints> {
    let cfg = state.cfg();
    let dns_addrs = state.server.dns_addrs.clone();
    tokio::task::spawn_blocking(move || {
        let can_sign = signer_for_cfg(&cfg).is_some();
        endpoints_for(&cfg, &dns_addrs, can_sign)
    })
    .await
    .map_err(|e| ApiError::internal(e.into()))
}

pub fn endpoints_for(cfg: &Config, bound: &[SocketAddr], can_sign: bool) -> Endpoints {
    let hostname = tls_hostname(cfg);
    let tls = cfg.server.tls.as_ref();
    let hp = |l: Option<&SocketAddr>| {
        Some(HostPort {
            host: hostname.clone()?,
            port: l?.port(),
        })
    };
    let doh_url = tls.and_then(|t| {
        let a = t.doh_listen.first()?;
        let port = if a.port() == 443 {
            String::new()
        } else {
            format!(":{}", a.port())
        };
        Some(format!(
            "https://{}{port}{}",
            hostname.as_ref()?,
            t.doh_path
        ))
    });
    let listen: Vec<IpAddr> = if cfg.server.listen.is_empty() {
        bound.iter().map(SocketAddr::ip).collect()
    } else {
        cfg.server.listen.iter().map(SocketAddr::ip).collect()
    };
    let wildcard = listen.iter().any(IpAddr::is_unspecified);
    let plain: Vec<String> = if cfg.api.advertise_addresses.is_empty() {
        listen
            .iter()
            .filter(|i| !i.is_unspecified() && !i.is_loopback())
            .map(IpAddr::to_string)
            .collect()
    } else {
        cfg.api
            .advertise_addresses
            .iter()
            .map(IpAddr::to_string)
            .collect()
    };
    Endpoints {
        doh_url,
        dot: hp(tls.and_then(|t| t.dot_listen.first())),
        doq: hp(tls.and_then(|t| t.doq_listen.first())),
        hostname: hostname.clone(),
        plain_wildcard: wildcard && cfg.api.advertise_addresses.is_empty(),
        plain,
        can_sign,
        querylog: super::querylog_plugin(cfg).is_some(),
    }
}

// ---------------------------------------------------------------------------
// Apple profile

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AppleProtocol {
    /// DNS-over-HTTPS (`DNSProtocol = HTTPS`, `ServerURL`).
    #[default]
    Doh,
    /// DNS-over-TLS (`DNSProtocol = TLS`, `ServerName`).
    Dot,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnDemand {
    /// No `OnDemandRules`: the OS applies the settings on every network.
    #[default]
    None,
    /// Explicit `Connect` on every network.
    Always,
    /// `Disconnect` on the listed SSIDs (e.g. home Wi-Fi, where plain DNS already reaches warren), `Connect` elsewhere.
    ExceptSsids,
}

/// Profile options (`GET /onboarding/apple/profile` query or `POST /onboarding/apple/token` body).
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct AppleProfileReq {
    pub protocol: AppleProtocol,
    pub on_demand: OnDemand,
    /// Trusted Wi-Fi names for `on_demand = except_ssids`. In a query string: comma separated.
    #[serde(deserialize_with = "csv_or_vec")]
    pub ssids: Vec<String>,
    /// CMS-sign the profile with the server's TLS certificate (shows "Verified" on iOS). 409 if no usable key.
    #[serde(deserialize_with = "flag")]
    pub signed: bool,
    /// Include the plain addresses as `ServerAddresses` (bootstrap without a DNS lookup of the hostname).
    #[serde(deserialize_with = "flag")]
    pub include_addresses: bool,
}

/// `true`/`false` as JSON bools or query-string text (`true`, `1`, `false`, `0`).
fn flag<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        B(bool),
        N(u64),
        S(String),
    }
    match V::deserialize(d)? {
        V::B(b) => Ok(b),
        V::N(n) => Ok(n != 0),
        V::S(s) => match s.as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" | "" => Ok(false),
            _ => Err(serde::de::Error::custom(format!(
                "expected a boolean, got {s:?}"
            ))),
        },
    }
}

fn csv_or_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        S(String),
        L(Vec<String>),
    }
    Ok(match V::deserialize(d)? {
        V::S(s) => s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        V::L(l) => l
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    })
}

impl AppleProfileReq {
    fn validate(&self) -> ApiResult<()> {
        if self.on_demand == OnDemand::ExceptSsids && self.ssids.is_empty() {
            return Err(ApiError::bad_request(
                "on_demand = except_ssids needs at least one ssid",
            ));
        }
        if self.ssids.len() > 32 || self.ssids.iter().any(|s| s.len() > 32) {
            return Err(ApiError::bad_request("at most 32 ssids of up to 32 bytes"));
        }
        Ok(())
    }
}

fn xml_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => o.push(c),
        }
    }
    o
}

/// Minimal plist value for the XML writer.
enum P {
    S(String),
    I(i64),
    B(bool),
    A(Vec<P>),
    D(Vec<(&'static str, P)>),
}

fn write_plist(v: &P, ind: usize, o: &mut String) {
    let pad = "\t".repeat(ind);
    match v {
        P::S(s) => o.push_str(&format!("{pad}<string>{}</string>\n", xml_escape(s))),
        P::I(i) => o.push_str(&format!("{pad}<integer>{i}</integer>\n")),
        P::B(b) => o.push_str(&format!("{pad}<{b}/>\n")),
        P::A(a) => {
            o.push_str(&format!("{pad}<array>\n"));
            a.iter().for_each(|x| write_plist(x, ind + 1, o));
            o.push_str(&format!("{pad}</array>\n"));
        }
        P::D(d) => {
            o.push_str(&format!("{pad}<dict>\n"));
            for (k, x) in d {
                o.push_str(&format!("{pad}\t<key>{k}</key>\n"));
                write_plist(x, ind + 1, o);
            }
            o.push_str(&format!("{pad}</dict>\n"));
        }
    }
}

/// Stable UUID (v4 layout) from a seed, so reinstalling a profile replaces the old one.
fn uuid_from(seed: &str) -> String {
    use sha2::Digest;
    let mut h: [u8; 16] = sha2::Sha256::digest(seed.as_bytes())[..16]
        .try_into()
        .unwrap();
    h[6] = (h[6] & 0x0f) | 0x40;
    h[8] = (h[8] & 0x3f) | 0x80;
    let x = hex::encode(h);
    format!(
        "{}-{}-{}-{}-{}",
        &x[0..8],
        &x[8..12],
        &x[12..16],
        &x[16..20],
        &x[20..32]
    )
}

/// Unsigned `.mobileconfig` XML plist with one `com.apple.dnsSettings.managed` payload.
pub fn mobileconfig(ep: &Endpoints, r: &AppleProfileReq) -> ApiResult<String> {
    r.validate()?;
    let host = ep.hostname.clone().ok_or_else(|| {
        ApiError::conflict(
            "encrypted DNS is not configured (server.tls with acme domains or cert_file)",
        )
    })?;
    let mut dns = vec![];
    match r.protocol {
        AppleProtocol::Doh => {
            let url = ep
                .doh_url
                .clone()
                .ok_or_else(|| ApiError::conflict("no server.tls.doh_listen configured"))?;
            dns.push(("DNSProtocol", P::S("HTTPS".into())));
            dns.push(("ServerURL", P::S(url)));
        }
        AppleProtocol::Dot => {
            let dot = ep
                .dot
                .clone()
                .ok_or_else(|| ApiError::conflict("no server.tls.dot_listen configured"))?;
            if dot.port != 853 {
                return Err(ApiError::conflict(format!(
                    "Apple DoT only uses port 853 (dot_listen is on {})",
                    dot.port
                )));
            }
            dns.push(("DNSProtocol", P::S("TLS".into())));
            dns.push(("ServerName", P::S(host.clone())));
        }
    }
    if r.include_addresses && !ep.plain.is_empty() {
        dns.push((
            "ServerAddresses",
            P::A(ep.plain.iter().cloned().map(P::S).collect()),
        ));
    }
    let proto = match r.protocol {
        AppleProtocol::Doh => "doh",
        AppleProtocol::Dot => "dot",
    };
    let base_id = format!(
        "cafe.warren.dns.{}",
        host.split('.').rev().collect::<Vec<_>>().join(".")
    );
    let label = format!("warren ({host}, {})", proto.to_uppercase());
    let mut payload = vec![
        ("PayloadType", P::S("com.apple.dnsSettings.managed".into())),
        (
            "PayloadIdentifier",
            P::S(format!("{base_id}.{proto}.settings")),
        ),
        (
            "PayloadUUID",
            P::S(uuid_from(&format!("{base_id}.{proto}.settings"))),
        ),
        ("PayloadVersion", P::I(1)),
        ("PayloadDisplayName", P::S(label.clone())),
        ("DNSSettings", P::D(dns)),
    ];
    let rule = |action: &str| ("Action", P::S(action.into()));
    match r.on_demand {
        OnDemand::None => {}
        OnDemand::Always => {
            payload.push(("OnDemandRules", P::A(vec![P::D(vec![rule("Connect")])])))
        }
        OnDemand::ExceptSsids => payload.push((
            "OnDemandRules",
            P::A(vec![
                P::D(vec![
                    rule("Disconnect"),
                    ("InterfaceTypeMatch", P::S("WiFi".into())),
                    (
                        "SSIDMatch",
                        P::A(r.ssids.iter().cloned().map(P::S).collect()),
                    ),
                ]),
                P::D(vec![rule("Connect")]),
            ]),
        )),
    }
    let root = P::D(vec![
        ("PayloadContent", P::A(vec![P::D(payload)])),
        (
            "PayloadDescription",
            P::S(format!(
                "Encrypted DNS via {host} ({}). Generated by warren.",
                proto.to_uppercase()
            )),
        ),
        ("PayloadDisplayName", P::S(label)),
        ("PayloadIdentifier", P::S(format!("{base_id}.{proto}"))),
        ("PayloadRemovalDisallowed", P::B(false)),
        ("PayloadType", P::S("Configuration".into())),
        (
            "PayloadUUID",
            P::S(uuid_from(&format!("{base_id}.{proto}"))),
        ),
        ("PayloadVersion", P::I(1)),
    ]);
    let mut o = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n",
    );
    write_plist(&root, 0, &mut o);
    o.push_str("</plist>\n");
    Ok(o)
}

fn filename(ep: &Endpoints, r: &AppleProfileReq) -> String {
    let host: String = ep
        .hostname
        .as_deref()
        .unwrap_or("warren")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "{host}-{}.mobileconfig",
        if r.protocol == AppleProtocol::Dot {
            "dot"
        } else {
            "doh"
        }
    )
}

// ---------------------------------------------------------------------------
// CMS signing (PKCS#7 SignedData, attached content)

/// Certificate chain (DER) + PKCS#8 key used for signing.
pub struct Signer {
    chain: Vec<Vec<u8>>,
    key_pkcs8: Vec<u8>,
}

/// Signing material: `server.tls.cert_file` + `key_file`, or the ACME files in `state_dir/acme/`.
pub fn signer(state: &AppState) -> Option<Signer> {
    signer_for_cfg(&state.cfg())
}

fn signer_for_cfg(cfg: &Config) -> Option<Signer> {
    let tls = cfg.server.tls.as_ref()?;
    let (c, k) = match (&tls.cert_file, &tls.key_file) {
        // Same paths the TLS listener reads (as configured, not config-dir relative).
        (Some(c), Some(k)) => (c.clone(), k.clone()),
        _ => {
            let d = cfg.server.state_dir.join("acme");
            (d.join("cert.pem"), d.join("key.pem"))
        }
    };
    signer_from_pem(&std::fs::read(c).ok()?, &std::fs::read(k).ok()?)
}

pub fn signer_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Option<Signer> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    let chain: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(cert_pem)
        .filter_map(Result::ok)
        .map(|c| c.to_vec())
        .collect();
    let key = PrivatePkcs8KeyDer::from_pem_slice(key_pem).ok()?;
    let s = Signer {
        chain,
        key_pkcs8: key.secret_pkcs8_der().to_vec(),
    };
    (!s.chain.is_empty() && s.alg().is_some()).then_some(s)
}

enum Alg {
    P256,
    P384,
    Rsa,
}

impl Signer {
    fn alg(&self) -> Option<Alg> {
        let rng = ring::rand::SystemRandom::new();
        use ring::signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING as P256, ECDSA_P384_SHA384_ASN1_SIGNING as P384,
            EcdsaKeyPair, RsaKeyPair,
        };
        if EcdsaKeyPair::from_pkcs8(&P256, &self.key_pkcs8, &rng).is_ok() {
            Some(Alg::P256)
        } else if EcdsaKeyPair::from_pkcs8(&P384, &self.key_pkcs8, &rng).is_ok() {
            Some(Alg::P384)
        } else if RsaKeyPair::from_pkcs8(&self.key_pkcs8).is_ok() {
            Some(Alg::Rsa)
        } else {
            None
        }
    }

    /// DER `ContentInfo { signedData }` wrapping `content`.
    pub fn sign(&self, content: &[u8]) -> anyhow::Result<Vec<u8>> {
        use cms::cert::x509::Certificate;
        use cms::cert::x509::attr::{Attribute, AttributeValue};
        use cms::cert::x509::der::asn1::{OctetString, SetOfVec, UtcTime};
        use cms::cert::x509::der::oid::db::{rfc5911, rfc5912};
        use cms::cert::x509::der::{Any, Decode, Encode, Tag};
        use cms::cert::x509::spki::AlgorithmIdentifierOwned;
        use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
        use cms::content_info::{CmsVersion, ContentInfo};
        use cms::signed_data::{
            CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo,
            SignerInfos,
        };
        use sha2::Digest;

        let alg = self
            .alg()
            .ok_or_else(|| anyhow::anyhow!("unsupported signing key"))?;
        let certs: Vec<Certificate> = self
            .chain
            .iter()
            .map(|d| Certificate::from_der(d))
            .collect::<Result<_, _>>()?;
        let leaf = &certs[0];
        let (digest_oid, sig_oid, digest) = match alg {
            Alg::P256 => (
                rfc5912::ID_SHA_256,
                rfc5912::ECDSA_WITH_SHA_256,
                sha2::Sha256::digest(content).to_vec(),
            ),
            Alg::P384 => (
                rfc5912::ID_SHA_384,
                rfc5912::ECDSA_WITH_SHA_384,
                sha2::Sha384::digest(content).to_vec(),
            ),
            Alg::Rsa => (
                rfc5912::ID_SHA_256,
                rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
                sha2::Sha256::digest(content).to_vec(),
            ),
        };
        let attr = |oid, v: AttributeValue| -> anyhow::Result<Attribute> {
            let mut values = SetOfVec::new();
            values.insert(v)?;
            Ok(Attribute { oid, values })
        };
        let now = cms::cert::x509::der::DateTime::from_system_time(SystemTime::now())?;
        let mut attrs = SetOfVec::new();
        attrs.insert(attr(
            rfc5911::ID_CONTENT_TYPE,
            Any::new(Tag::ObjectIdentifier, rfc5911::ID_DATA.as_bytes())?,
        )?)?;
        attrs.insert(attr(
            rfc5911::ID_MESSAGE_DIGEST,
            Any::new(Tag::OctetString, digest)?,
        )?)?;
        attrs.insert(attr(
            rfc5911::ID_SIGNING_TIME,
            Any::from_der(&UtcTime::from_date_time(now)?.to_der()?)?,
        )?)?;
        // RFC 5652 5.4: the signature covers the DER of the attributes as an explicit SET OF.
        let to_sign = attrs.to_der()?;
        let rng = ring::rand::SystemRandom::new();
        let sig = match alg {
            Alg::P256 | Alg::P384 => {
                let a = if matches!(alg, Alg::P256) {
                    &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING
                } else {
                    &ring::signature::ECDSA_P384_SHA384_ASN1_SIGNING
                };
                let k = ring::signature::EcdsaKeyPair::from_pkcs8(a, &self.key_pkcs8, &rng)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                k.sign(&rng, &to_sign)
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .as_ref()
                    .to_vec()
            }
            Alg::Rsa => {
                let k = ring::signature::RsaKeyPair::from_pkcs8(&self.key_pkcs8)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let mut s = vec![0; k.public().modulus_len()];
                k.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, &to_sign, &mut s)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                s
            }
        };
        let digest_alg = AlgorithmIdentifierOwned {
            oid: digest_oid,
            parameters: None,
        };
        let signer = SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: leaf.tbs_certificate.issuer.clone(),
                serial_number: leaf.tbs_certificate.serial_number.clone(),
            }),
            digest_alg: digest_alg.clone(),
            signed_attrs: Some(attrs),
            signature_algorithm: AlgorithmIdentifierOwned {
                oid: sig_oid,
                parameters: matches!(alg, Alg::Rsa).then(Any::null),
            },
            signature: OctetString::new(sig)?,
            unsigned_attrs: None,
        };
        let mut digests = SetOfVec::new();
        digests.insert(digest_alg)?;
        let mut cert_set = SetOfVec::new();
        for c in certs {
            cert_set.insert(CertificateChoices::Certificate(c))?;
        }
        let mut signers = SetOfVec::new();
        signers.insert(signer)?;
        let sd = SignedData {
            version: CmsVersion::V1,
            digest_algorithms: digests,
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: rfc5911::ID_DATA,
                econtent: Some(Any::new(Tag::OctetString, content)?),
            },
            certificates: Some(CertificateSet(cert_set)),
            crls: None,
            signer_infos: SignerInfos(signers),
        };
        let ci = ContentInfo {
            content_type: rfc5911::ID_SIGNED_DATA,
            content: Any::from_der(&sd.to_der()?)?,
        };
        Ok(ci.to_der()?)
    }
}

/// Render the profile (signed when requested) as a raw response.
/// Cert/key disk reads and CMS signing run on the blocking pool.
pub async fn profile_response(state: &AppState, r: &AppleProfileReq) -> ApiResult<ApiResponse> {
    let cfg = state.cfg();
    let dns_addrs = state.server.dns_addrs.clone();
    let r = r.clone();
    tokio::task::spawn_blocking(move || {
        let s = signer_for_cfg(&cfg);
        let ep = endpoints_for(&cfg, &dns_addrs, s.is_some());
        let xml = mobileconfig(&ep, &r)?;
        let bytes = if r.signed {
            let s = s.ok_or_else(|| {
                ApiError::conflict(
                    "no usable TLS certificate/key to sign with (ECDSA P-256/P-384 or RSA, PKCS#8)",
                )
            })?;
            s.sign(xml.as_bytes()).map_err(ApiError::internal)?
        } else {
            xml.into_bytes()
        };
        Ok(ApiResponse::raw(RawBody {
            content_type: MOBILECONFIG_TYPE,
            filename: Some(filename(&ep, &r)),
            bytes,
        }))
    })
    .await
    .map_err(|e| ApiError::internal(e.into()))?
}

// ---------------------------------------------------------------------------
// Download tokens

#[derive(Debug, Serialize, JsonSchema)]
pub struct DownloadToken {
    /// Opaque, 32 hex chars. Works without auth until `expires_at`.
    pub token: String,
    /// Path under the API (`/api/v1/onboarding/apple/download/<token>`). The UI prefixes its origin for the QR code.
    pub path: String,
    /// Unix seconds.
    pub expires_at: u64,
}

fn tokens() -> &'static Mutex<HashMap<String, (Instant, AppleProfileReq)>> {
    static T: OnceLock<Mutex<HashMap<String, (Instant, AppleProfileReq)>>> = OnceLock::new();
    T.get_or_init(Mutex::default)
}

pub async fn issue_token(state: &AppState, r: AppleProfileReq) -> ApiResult<ApiResponse> {
    // Fail now (not when the phone scans) if the profile cannot be built.
    let cfg = state.cfg();
    let dns_addrs = state.server.dns_addrs.clone();
    let check_req = r.clone();
    tokio::task::spawn_blocking(move || -> ApiResult<()> {
        let has_signer = signer_for_cfg(&cfg).is_some();
        let ep = endpoints_for(&cfg, &dns_addrs, has_signer);
        mobileconfig(&ep, &check_req)?;
        if check_req.signed && !has_signer {
            return Err(ApiError::conflict(
                "no usable TLS certificate/key to sign with",
            ));
        }
        Ok(())
    })
    .await
    .map_err(|e| ApiError::internal(e.into()))??;
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|e| ApiError::internal(anyhow::anyhow!("{e}")))?;
    let token = hex::encode(raw);
    let mut t = tokens().lock().unwrap();
    let now = Instant::now();
    t.retain(|_, (exp, _)| *exp > now);
    if t.len() >= MAX_TOKENS
        && let Some(k) = t
            .iter()
            .min_by_key(|(_, (e, _))| *e)
            .map(|(k, _)| k.clone())
    {
        t.remove(&k);
    }
    t.insert(token.clone(), (now + TOKEN_TTL, r));
    let expires_at = unix_now() + TOKEN_TTL.as_secs();
    ok(DownloadToken {
        path: format!("{}/onboarding/apple/download/{token}", super::PREFIX),
        token,
        expires_at,
    })
}

pub async fn download(state: &AppState, token: &str) -> ApiResult<ApiResponse> {
    let r = {
        let mut t = tokens().lock().unwrap();
        let now = Instant::now();
        t.retain(|_, (exp, _)| *exp > now);
        t.get(token).map(|(_, r)| r.clone())
    };
    let r = r.ok_or_else(|| {
        ApiError::new(
            410,
            "expired",
            "download link expired or unknown; generate a new QR code",
        )
    })?;
    profile_response(state, &r).await
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Device check

/// Last encrypted connection per client, recorded once per connection by the TLS listeners.
#[derive(Default)]
struct Seen {
    // [dot, doh, doq]: (last unix secs, connections)
    map: HashMap<IpAddr, [(u64, u64); 3]>,
}

fn seen_table() -> &'static Mutex<Seen> {
    static S: OnceLock<Mutex<Seen>> = OnceLock::new();
    S.get_or_init(Mutex::default)
}

fn slot(p: Transport) -> Option<usize> {
    match p {
        Transport::Dot => Some(0),
        Transport::Doh => Some(1),
        Transport::Doq => Some(2),
        _ => None,
    }
}
const SLOTS: [Transport; 3] = [Transport::Dot, Transport::Doh, Transport::Doq];

/// Record a new encrypted connection from `ip` (called per connection, not per query).
pub fn seen(ip: IpAddr, p: Transport) {
    let Some(i) = slot(p) else { return };
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        c => c,
    };
    seen_table().lock().unwrap().record(ip, i, unix_now());
}

impl Seen {
    fn record(&mut self, ip: IpAddr, slot: usize, now: u64) {
        if self.map.len() >= MAX_SEEN && !self.map.contains_key(&ip) {
            // Evict the least recently seen client (O(n) only when full, n <= MAX_SEEN).
            if let Some(k) = self
                .map
                .iter()
                .min_by_key(|(_, v)| v.iter().map(|x| x.0).max().unwrap_or(0))
                .map(|(k, _)| *k)
            {
                self.map.remove(&k);
            }
        }
        let e = &mut self.map.entry(ip).or_default()[slot];
        e.0 = now;
        e.1 += 1;
    }
}

#[derive(Debug, Serialize, JsonSchema, PartialEq)]
pub struct ProtocolSeen {
    /// `dot`, `doh` or `doq`.
    pub protocol: String,
    /// Unix seconds of the last connection.
    pub last_seen: u64,
    /// Connections since the server started (not queries: one DoT/DoH connection carries many).
    pub count: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct DeviceCheck {
    pub client: String,
    /// Encrypted connections (DoT/DoH/DoQ) seen in the window, most recent first. Recorded per connection
    /// by the listeners (in memory, per node, reset on restart).
    pub encrypted: Vec<ProtocolSeen>,
    /// All queries from this client in the window, from the query log (any transport). `None` without a query-log plugin.
    pub queries: Option<QueryActivity>,
    /// Verdict: `dot` / `doh` / `doq` (most recent encrypted connection), `plain` (queries logged but no
    /// encrypted connection, so UDP/TCP 53), or `None` (nothing seen).
    pub latest: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema, PartialEq)]
pub struct QueryActivity {
    pub total: u64,
    /// Unix seconds of the newest logged query.
    pub last_seen: Option<u64>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckQuery {
    /// Client IP. Omit to list recently seen encrypted clients instead.
    pub client: Option<String>,
    /// Only report activity newer than this many seconds (default 3600).
    pub since_secs: Option<u64>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RecentClient {
    pub client: String,
    pub protocols: Vec<ProtocolSeen>,
}

fn encrypted_for(ip: IpAddr, since: u64) -> Vec<ProtocolSeen> {
    let s = seen_table().lock().unwrap();
    s.map.get(&ip).map(|v| protos(v, since)).unwrap_or_default()
}

fn protos(v: &[(u64, u64); 3], since: u64) -> Vec<ProtocolSeen> {
    let mut o: Vec<ProtocolSeen> = SLOTS
        .iter()
        .zip(v)
        .filter(|(_, (t, _))| *t > 0 && *t >= since)
        .map(|(p, (t, n))| ProtocolSeen {
            protocol: p.as_str().into(),
            last_seen: *t,
            count: *n,
        })
        .collect();
    o.sort_by_key(|p| std::cmp::Reverse(p.last_seen));
    o
}

/// `GET /onboarding/check?client=IP`.
pub async fn check(state: &AppState, q: CheckQuery) -> ApiResult<ApiResponse> {
    let since = unix_now().saturating_sub(q.since_secs.unwrap_or(3600));
    let Some(c) = q.client.filter(|c| !c.is_empty()) else {
        // No client: recently seen encrypted clients, newest first.
        let s = seen_table().lock().unwrap();
        let mut out: Vec<RecentClient> = s
            .map
            .iter()
            .filter_map(|(ip, v)| {
                let protocols = protos(v, since);
                (!protocols.is_empty()).then(|| RecentClient {
                    client: ip.to_string(),
                    protocols,
                })
            })
            .collect();
        drop(s);
        out.sort_by_key(|r| {
            std::cmp::Reverse(r.protocols.iter().map(|p| p.last_seen).max().unwrap_or(0))
        });
        out.truncate(100);
        return ok(out);
    };
    let ip: IpAddr = c
        .parse()
        .map_err(|_| ApiError::bad_request(format!("client: not an IP: {c}")))?;
    let encrypted = encrypted_for(ip, since);
    let mut queries = None;
    if super::querylog_plugin(&state.cfg()).is_some() {
        // pg-querylog `since` is epoch milliseconds (or RFC 3339).
        let q = format!("since={}&top=1", since * 1000);
        if let Ok(ApiResponse { body: Some(b), .. }) =
            super::querylog(state, "client_summary", &q, Some(&ip.to_string())).await
        {
            let last_seen = b
                .get("last_seen")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<jiff::Timestamp>().ok())
                .map(|t| t.as_second().max(0) as u64);
            queries = Some(QueryActivity {
                total: b.get("total").and_then(Value::as_u64).unwrap_or(0),
                last_seen,
            });
        }
    }
    let latest = match (encrypted.first(), &queries) {
        (Some(p), _) => Some(p.protocol.clone()),
        (None, Some(q)) if q.total > 0 => Some("plain".into()),
        _ => None,
    };
    ok(DeviceCheck {
        client: ip.to_string(),
        encrypted,
        queries,
        latest,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use serde_json::{Value, json};

    use super::*;
    use crate::api::{ApiRequest, PREFIX, handle};
    use crate::server::Server;

    const ADMIN: &str = "onb-admin-token";
    const READER: &str = "onb-read-token";

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("warren-onb-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Server with DoT/DoH/DoQ on random ports and a self-signed cert for `dns.example.test`.
    async fn setup(tag: &str, tls: bool) -> (PathBuf, Arc<AppState>) {
        let d = tmp(tag);
        std::fs::write(d.join("admin.token"), ADMIN).unwrap();
        std::fs::write(d.join("read.token"), READER).unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["dns.example.test".into()]).unwrap();
        std::fs::write(d.join("cert.pem"), ck.cert.pem()).unwrap();
        std::fs::write(d.join("key.pem"), ck.signing_key.serialize_pem()).unwrap();
        let tls = if tls {
            format!(
                r#", "tls": {{ "dot_listen": ["127.0.0.1:0"], "doh_listen": ["127.0.0.1:0"], "doq_listen": ["127.0.0.1:0"], "doh_path": "/q", "cert_file": "{d}/cert.pem", "key_file": "{d}/key.pem" }}"#,
                d = d.display()
            )
        } else {
            String::new()
        };
        let cfg = format!(
            r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": null, "control_socket": "{d}/c.sock", "state_dir": "{d}"{tls} }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }},
  "api": {{
    "advertise_addresses": ["192.0.2.53", "2001:db8::53"],
    "tokens": [
      {{ "name": "root", "role": "admin", "secret": {{ "file": "admin.token" }} }},
      {{ "name": "viewer", "secret": {{ "file": "read.token" }} }}
    ]
  }}
}}"#,
            d = d.display()
        );
        let path = d.join("warren.jsonc");
        std::fs::write(&path, cfg).unwrap();
        let server = Server::start(Config::load(&path).unwrap(), Some(path))
            .await
            .unwrap();
        (d, AppState::new(server))
    }

    async fn call(
        s: &AppState,
        method: &str,
        path: &str,
        tok: Option<&str>,
        body: Option<Value>,
    ) -> ApiResponse {
        let mut r = ApiRequest::new(method, &format!("{PREFIX}{path}"));
        if let Some(t) = tok {
            r = r.bearer(t);
        }
        if let Some(b) = body {
            r = r.json(b);
        }
        handle(s, r).await
    }

    fn plist_of(bytes: &[u8]) -> plist::Dictionary {
        plist::from_bytes::<plist::Value>(bytes)
            .expect("valid plist")
            .into_dictionary()
            .expect("dict root")
    }

    fn dns_payload(root: &plist::Dictionary) -> plist::Dictionary {
        let c = root["PayloadContent"].as_array().unwrap();
        assert_eq!(c.len(), 1);
        let p = c[0].as_dictionary().unwrap().clone();
        assert_eq!(
            p["PayloadType"].as_string(),
            Some("com.apple.dnsSettings.managed")
        );
        p
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn endpoints_derive_from_config() {
        let (d, s) = setup("ep", true).await;
        let r = call(&s, "GET", "/onboarding", Some(READER), None).await;
        assert_eq!(r.status, 200);
        let v = r.body.unwrap();
        let doh = s.server.tls_addrs.doh[0].port();
        let dot = s.server.tls_addrs.dot[0].port();
        // Config ports are 0 here, so the derived ports are the configured ones (0); check shape and host.
        assert_eq!(v["hostname"], "dns.example.test");
        assert_eq!(v["doh_url"], "https://dns.example.test:0/q");
        assert_eq!(v["dot"], json!({"host": "dns.example.test", "port": 0}));
        assert_eq!(v["plain"], json!(["192.0.2.53", "2001:db8::53"]));
        assert_eq!(v["can_sign"], true);
        assert_eq!(v["querylog"], false);
        assert!(doh > 0 && dot > 0);
        s.server.shutdown().await;
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn endpoints_from_production_shape() {
        // Mirrors Tower's local.jsonc: DoH on 8443, DoT/DoQ on 853, acme domain, wildcard listen.
        let cfg: Config = crate::config::parse_jsonc(
            r#"{ "server": { "listen": ["0.0.0.0:53"], "control_socket": "/tmp/x.sock", "state_dir": "/tmp/x",
                 "tls": { "dot_listen": ["0.0.0.0:853"], "doq_listen": ["0.0.0.0:853"], "doh_listen": ["0.0.0.0:8443"], "doh_path": "/dns-query",
                          "acme": { "domains": ["dns.asdf.cafe"], "cloudflare": { "api_token_env": "CF" } } } },
                 "upstream": { "servers": ["udp://127.0.0.1:9"] },
                 "api": { "advertise_addresses": ["192.168.0.101", "fd44:1169:b238:ea01::101"] } }"#,
            "test",
        )
        .unwrap();
        let e = endpoints_for(&cfg, &[], false);
        assert_eq!(
            e.doh_url.as_deref(),
            Some("https://dns.asdf.cafe:8443/dns-query")
        );
        assert_eq!(
            e.dot,
            Some(HostPort {
                host: "dns.asdf.cafe".into(),
                port: 853
            })
        );
        assert_eq!(
            e.doq,
            Some(HostPort {
                host: "dns.asdf.cafe".into(),
                port: 853
            })
        );
        assert_eq!(e.plain, vec!["192.168.0.101", "fd44:1169:b238:ea01::101"]);
        assert!(!e.plain_wildcard);
        let x = mobileconfig(
            &e,
            &AppleProfileReq {
                protocol: AppleProtocol::Dot,
                ..Default::default()
            },
        )
        .unwrap();
        let root = plist_of(x.as_bytes());
        let p = dns_payload(&root);
        let dns = p["DNSSettings"].as_dictionary().unwrap();
        assert_eq!(dns["DNSProtocol"].as_string(), Some("TLS"));
        assert_eq!(dns["ServerName"].as_string(), Some("dns.asdf.cafe"));
        // 443 drops the port from the URL
        let mut cfg2 = cfg.clone();
        cfg2.server.tls.as_mut().unwrap().doh_listen = vec!["0.0.0.0:443".parse().unwrap()];
        cfg2.api.advertise_addresses.clear();
        let e2 = endpoints_for(&cfg2, &[], false);
        assert_eq!(
            e2.doh_url.as_deref(),
            Some("https://dns.asdf.cafe/dns-query")
        );
        assert!(e2.plain.is_empty() && e2.plain_wildcard);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn profile_unsigned_doh_with_ssid_rules_parses() {
        let (d, s) = setup("prof", true).await;
        let r = call(&s, "GET", "/onboarding/apple/profile?protocol=doh&on_demand=except_ssids&ssids=Home%20%26%20Co,Cabin&include_addresses=true", Some(ADMIN), None).await;
        assert_eq!(r.status, 200, "{:?}", r.body);
        let raw = r.raw.unwrap();
        assert_eq!(raw.content_type, "application/x-apple-aspen-config");
        assert_eq!(
            raw.filename.as_deref(),
            Some("dns.example.test-doh.mobileconfig")
        );
        let root = plist_of(&raw.bytes);
        assert_eq!(root["PayloadType"].as_string(), Some("Configuration"));
        assert_eq!(root["PayloadVersion"].as_signed_integer(), Some(1));
        let p = dns_payload(&root);
        let dns = p["DNSSettings"].as_dictionary().unwrap();
        assert_eq!(dns["DNSProtocol"].as_string(), Some("HTTPS"));
        assert_eq!(
            dns["ServerURL"].as_string(),
            Some("https://dns.example.test:0/q")
        );
        let addrs: Vec<_> = dns["ServerAddresses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_string().unwrap())
            .collect();
        assert_eq!(addrs, ["192.0.2.53", "2001:db8::53"]);
        let rules = p["OnDemandRules"].as_array().unwrap();
        let r0 = rules[0].as_dictionary().unwrap();
        assert_eq!(r0["Action"].as_string(), Some("Disconnect"));
        let ssids: Vec<_> = r0["SSIDMatch"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_string().unwrap())
            .collect();
        assert_eq!(ssids, ["Home & Co", "Cabin"], "XML escaping round trips");
        assert_eq!(
            rules[1].as_dictionary().unwrap()["Action"].as_string(),
            Some("Connect")
        );
        // UUIDs are stable so reinstalling replaces the profile.
        let again = call(
            &s,
            "GET",
            "/onboarding/apple/profile?protocol=doh",
            Some(ADMIN),
            None,
        )
        .await
        .raw
        .unwrap();
        assert_eq!(plist_of(&again.bytes)["PayloadUUID"], root["PayloadUUID"]);
        assert!(
            !plist_of(&again.bytes)["PayloadContent"].as_array().unwrap()[0]
                .as_dictionary()
                .unwrap()
                .contains_key("OnDemandRules")
        );
        // always
        let a = call(
            &s,
            "GET",
            "/onboarding/apple/profile?on_demand=always",
            Some(ADMIN),
            None,
        )
        .await
        .raw
        .unwrap();
        let rules = dns_payload(&plist_of(&a.bytes))["OnDemandRules"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(rules.len(), 1);
        // errors
        let e = call(
            &s,
            "GET",
            "/onboarding/apple/profile?on_demand=except_ssids",
            Some(ADMIN),
            None,
        )
        .await;
        assert_eq!(e.status, 400);
        assert_eq!(
            call(
                &s,
                "GET",
                "/onboarding/apple/profile?protocol=bogus",
                Some(ADMIN),
                None
            )
            .await
            .status,
            400
        );
        // DoT on a non-853 port is refused (Apple ignores the port)
        assert_eq!(
            call(
                &s,
                "GET",
                "/onboarding/apple/profile?protocol=dot",
                Some(ADMIN),
                None
            )
            .await
            .status,
            409
        );
        // admin only
        assert_eq!(
            call(&s, "GET", "/onboarding/apple/profile", Some(READER), None)
                .await
                .status,
            403
        );
        assert_eq!(
            call(&s, "GET", "/onboarding/apple/profile", None, None)
                .await
                .status,
            401
        );
        s.server.shutdown().await;
        std::fs::remove_dir_all(d).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn profile_signed_is_valid_cms() {
        use cms::cert::x509::der::{Decode, Encode};
        let (d, s) = setup("sign", true).await;
        let r = call(
            &s,
            "GET",
            "/onboarding/apple/profile?signed=true",
            Some(ADMIN),
            None,
        )
        .await;
        assert_eq!(r.status, 200, "{:?}", r.body);
        let der = r.raw.unwrap().bytes;
        let ci = cms::content_info::ContentInfo::from_der(&der).expect("ContentInfo");
        assert_eq!(
            ci.content_type,
            cms::cert::x509::der::oid::db::rfc5911::ID_SIGNED_DATA
        );
        let sd = cms::signed_data::SignedData::from_der(&ci.content.to_der().unwrap())
            .expect("SignedData");
        let econtent = sd.encap_content_info.econtent.unwrap();
        let root = plist_of(econtent.value());
        assert_eq!(
            dns_payload(&root)["DNSSettings"].as_dictionary().unwrap()["DNSProtocol"].as_string(),
            Some("HTTPS")
        );
        // Verify the signature over the signed attributes with the certificate's public key.
        let si = sd.signer_infos.0.get(0).unwrap();
        let signed = si.signed_attrs.as_ref().unwrap().to_der().unwrap();
        let cert = match sd.certificates.unwrap().0.get(0).unwrap() {
            cms::cert::CertificateChoices::Certificate(c) => c.clone(),
            _ => panic!(),
        };
        let spk = cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()
            .to_vec();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, spk)
            .verify(&signed, si.signature.as_bytes())
            .expect("signature verifies");
        // openssl, when present, agrees (content + digest + signature; self-signed so -noverify).
        if std::process::Command::new("openssl")
            .arg("version")
            .output()
            .is_ok()
        {
            let f = d.join("p.mobileconfig");
            std::fs::write(&f, &der).unwrap();
            let o = std::process::Command::new("openssl")
                .args(["cms", "-verify", "-noverify", "-inform", "DER", "-in"])
                .arg(&f)
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "openssl: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            assert!(String::from_utf8_lossy(&o.stdout).contains("com.apple.dnsSettings.managed"));
        }
        s.server.shutdown().await;
        std::fs::remove_dir_all(d).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn download_token_flow() {
        let (d, s) = setup("tok", true).await;
        assert_eq!(
            call(
                &s,
                "POST",
                "/onboarding/apple/token",
                Some(READER),
                Some(json!({}))
            )
            .await
            .status,
            403
        );
        let r = call(
            &s,
            "POST",
            "/onboarding/apple/token",
            Some(ADMIN),
            Some(json!({"protocol": "doh", "on_demand": "except_ssids", "ssids": ["Home"]})),
        )
        .await;
        assert_eq!(r.status, 200, "{:?}", r.body);
        let v = r.body.unwrap();
        let path = v["path"]
            .as_str()
            .unwrap()
            .strip_prefix(PREFIX)
            .unwrap()
            .to_string();
        assert_eq!(v["token"].as_str().unwrap().len(), 32);
        assert!(v["expires_at"].as_u64().unwrap() > unix_now());
        // no bearer needed: the token is the credential
        let dl = call(&s, "GET", &path, None, None).await;
        assert_eq!(dl.status, 200);
        let root = plist_of(&dl.raw.unwrap().bytes);
        assert_eq!(
            dns_payload(&root)["OnDemandRules"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let bad = call(
            &s,
            "GET",
            "/onboarding/apple/download/00000000000000000000000000000000",
            None,
            None,
        )
        .await;
        assert_eq!(bad.status, 410);
        // invalid options fail at issue time
        assert_eq!(
            call(
                &s,
                "POST",
                "/onboarding/apple/token",
                Some(ADMIN),
                Some(json!({"on_demand": "except_ssids"}))
            )
            .await
            .status,
            400
        );
        s.server.shutdown().await;
        std::fs::remove_dir_all(d).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_tls_is_conflict() {
        let (d, s) = setup("notls", false).await;
        let v = call(&s, "GET", "/onboarding", Some(READER), None)
            .await
            .body
            .unwrap();
        assert_eq!(v["hostname"], Value::Null);
        assert_eq!(v["doh_url"], Value::Null);
        assert_eq!(
            call(&s, "GET", "/onboarding/apple/profile", Some(ADMIN), None)
                .await
                .status,
            409
        );
        s.server.shutdown().await;
        std::fs::remove_dir_all(d).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn check_reports_encrypted_connections() {
        let (d, s) = setup("check", true).await;
        // Real DoT connection to the listener records the client once per connection.
        let addr = s.server.tls_addrs.dot[0];
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        drop(tcp);
        let ip = "127.0.0.1";
        let mut seen_dot = false;
        for _ in 0..50 {
            let v = call(
                &s,
                "GET",
                &format!("/onboarding/check?client={ip}"),
                Some(READER),
                None,
            )
            .await
            .body
            .unwrap();
            if v["latest"] == "dot" {
                assert_eq!(v["encrypted"][0]["protocol"], "dot");
                assert!(v["encrypted"][0]["count"].as_u64().unwrap() >= 1);
                assert_eq!(v["queries"], Value::Null, "no query-log plugin");
                seen_dot = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(seen_dot);
        seen("::ffff:10.9.9.9".parse().unwrap(), Transport::Doh);
        let v = call(
            &s,
            "GET",
            "/onboarding/check?client=10.9.9.9",
            Some(READER),
            None,
        )
        .await
        .body
        .unwrap();
        assert_eq!(v["latest"], "doh", "v4-mapped addresses fold to v4");
        let list = call(&s, "GET", "/onboarding/check", Some(READER), None)
            .await
            .body
            .unwrap();
        assert!(
            list.as_array()
                .unwrap()
                .iter()
                .any(|c| c["client"] == "10.9.9.9")
        );
        let v = call(
            &s,
            "GET",
            "/onboarding/check?client=10.1.1.1",
            Some(READER),
            None,
        )
        .await
        .body
        .unwrap();
        assert_eq!(v["latest"], Value::Null);
        assert_eq!(
            call(
                &s,
                "GET",
                "/onboarding/check?client=nope",
                Some(READER),
                None
            )
            .await
            .status,
            400
        );
        s.server.shutdown().await;
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn seen_table_is_bounded() {
        let mut t = Seen::default();
        for i in 0..(MAX_SEEN as u32 + 10) {
            t.record(
                IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000 + i)),
                2,
                1000 + u64::from(i),
            );
        }
        assert_eq!(t.map.len(), MAX_SEEN);
        // oldest were evicted, newest kept
        assert!(
            !t.map
                .contains_key(&IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000)))
        );
        assert!(t.map.contains_key(&IpAddr::V4(std::net::Ipv4Addr::from(
            0x0b00_0000 + MAX_SEEN as u32 + 9
        ))));
        assert_eq!(
            slot(Transport::Udp),
            None,
            "plain transports are not recorded here"
        );
    }
}
