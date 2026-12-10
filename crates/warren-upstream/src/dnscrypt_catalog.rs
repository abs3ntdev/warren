//! Minisign-verified DNSCrypt public resolver & anonymized relay catalog, built-in
//! starter directory, and disk cache under `<state_dir>/dnscrypt/`.

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use blake2::{Blake2b512, Digest as _};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use crate::stamp::{decode_stamp, encode_dnscrypt_stamp, encode_doh_stamp, encode_dot_stamp};

/// Official DNSCrypt resolvers-list minisign public key.
pub const DNSCRYPT_MINISIGN_PUBKEY: &str =
    "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

/// Official DNSCrypt v3 public resolvers directory URL.
pub const DEFAULT_RESOLVERS_URL: &str =
    "https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md";

/// Official DNSCrypt v3 anonymized relays directory URL.
pub const DEFAULT_RELAYS_URL: &str = "https://download.dnscrypt.info/resolvers-list/v3/relays.md";

const MAX_CATALOG_MD_BYTES: usize = 4 * 1024 * 1024;
const MAX_MINISIG_BYTES: usize = 64 * 1024;
const CATALOG_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

/// A resolver entry from the built-in or minisign-verified public resolvers catalog.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogResolver {
    pub name: String,
    pub description: String,
    pub stamp: String,
    pub protocol: String,
    pub addr: Option<String>,
    pub ipv6: bool,
    pub provider_name: Option<String>,
    pub dnssec: bool,
    pub no_log: bool,
    pub no_filter: bool,
    pub has_pins: bool,
}

/// An Anonymized DNSCrypt relay entry from the minisign-verified relays catalog.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogRelay {
    pub name: String,
    pub description: String,
    pub stamp: String,
    pub addr: String,
    pub ipv6: bool,
}

/// Complete resolver & relay catalog returned to API/UI callers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnscryptCatalog {
    /// `"builtin"` or `"synced"`.
    pub source: String,
    pub synced_at_unix: Option<u64>,
    pub verified: bool,
    pub resolvers: Vec<CatalogResolver>,
    pub relays: Vec<CatalogRelay>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CatalogMeta {
    synced_at_unix: u64,
    verified: bool,
    resolvers_url: String,
    relays_url: String,
}

/// Verify a minisign signature (`sig_text`) over `data` against a base64-encoded minisign
/// public key (`pubkey_b64`).
///
/// Supports both prehashed (`"ED"`, BLAKE2b-512) and legacy (`"Ed"`, raw message) minisign
/// signatures, and verifies both the primary signature and the global signature over
/// `primary_sig || trusted_comment`.
pub fn verify_minisign(data: &[u8], sig_text: &str, pubkey_b64: &str) -> Result<()> {
    let pubkey_line = pubkey_b64
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("untrusted comment:"))
        .context("empty minisign public key")?;
    let pub_bytes = STANDARD
        .decode(pubkey_line)
        .context("invalid base64 in minisign public key")?;
    ensure!(
        pub_bytes.len() == 42,
        "invalid minisign public key length: expected 42 bytes, got {}",
        pub_bytes.len()
    );
    ensure!(
        &pub_bytes[0..2] == b"Ed",
        "unsupported minisign public key algorithm"
    );
    let pub_key_id = &pub_bytes[2..10];
    let pub_key = &pub_bytes[10..42];

    let lines: Vec<&str> = sig_text
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .collect();
    ensure!(
        lines.len() >= 4,
        "truncated minisign signature: expected 4 lines, got {}",
        lines.len()
    );
    ensure!(
        lines[0].starts_with("untrusted comment:"),
        "missing minisign untrusted comment line"
    );

    let sig_block = STANDARD
        .decode(lines[1].trim())
        .context("invalid base64 in minisign signature block")?;
    ensure!(
        sig_block.len() == 74,
        "invalid minisign signature block length: expected 74 bytes, got {}",
        sig_block.len()
    );
    let sig_alg = &sig_block[0..2];
    let sig_key_id = &sig_block[2..10];
    let primary_sig = &sig_block[10..74];
    ensure!(sig_key_id == pub_key_id, "minisign key ID mismatch");

    let trusted_comment = lines[2]
        .strip_prefix("trusted comment: ")
        .context("missing minisign trusted comment prefix")?;

    let global_sig = STANDARD
        .decode(lines[3].trim())
        .context("invalid base64 in minisign global signature")?;
    ensure!(
        global_sig.len() == 64,
        "invalid minisign global signature length: expected 64 bytes, got {}",
        global_sig.len()
    );

    let verifier = UnparsedPublicKey::new(&ED25519, pub_key);
    match sig_alg {
        b"ED" => {
            let digest = Blake2b512::digest(data);
            verifier
                .verify(&digest, primary_sig)
                .map_err(|_| anyhow!("minisign prehashed signature verification failed"))?;
        }
        b"Ed" => {
            verifier
                .verify(data, primary_sig)
                .map_err(|_| anyhow!("minisign legacy signature verification failed"))?;
        }
        _ => bail!("unsupported minisign signature algorithm"),
    }

    let mut global_payload = Vec::with_capacity(primary_sig.len() + trusted_comment.len());
    global_payload.extend_from_slice(primary_sig);
    global_payload.extend_from_slice(trusted_comment.as_bytes());
    verifier
        .verify(&global_payload, &global_sig)
        .map_err(|_| anyhow!("minisign global signature verification failed"))?;

    Ok(())
}

fn is_ipv6_addr(addr: Option<&str>) -> bool {
    addr.and_then(|s| s.parse::<SocketAddr>().ok())
        .is_some_and(|sa| sa.is_ipv6())
}

struct RawMdEntry {
    name: String,
    description: String,
    stamp: String,
}

fn parse_markdown_entries(md: &str) -> Vec<RawMdEntry> {
    let mut entries = Vec::new();
    let mut current_name: Option<String> = None;
    let mut desc_lines: Vec<String> = Vec::new();
    let mut current_stamp: Option<String> = None;

    let flush = |entries: &mut Vec<RawMdEntry>,
                 name: &mut Option<String>,
                 desc: &mut Vec<String>,
                 stamp: &mut Option<String>| {
        if let (Some(n), Some(s)) = (name.take(), stamp.take()) {
            entries.push(RawMdEntry {
                name: n,
                description: desc.join(" "),
                stamp: s,
            });
        } else {
            *name = None;
            *stamp = None;
        }
        desc.clear();
    };

    for line in md.lines() {
        let trimmed = line.trim();
        if let Some(heading) = trimmed.strip_prefix("## ") {
            flush(
                &mut entries,
                &mut current_name,
                &mut desc_lines,
                &mut current_stamp,
            );
            let heading = heading.trim();
            if !heading.is_empty() {
                current_name = Some(heading.to_owned());
            }
            continue;
        }
        if current_name.is_none() || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("sdns://") {
            if current_stamp.is_none()
                && let Some(token) = trimmed.split_whitespace().next()
            {
                current_stamp = Some(token.to_owned());
            }
        } else {
            desc_lines.push(trimmed.to_owned());
        }
    }
    flush(
        &mut entries,
        &mut current_name,
        &mut desc_lines,
        &mut current_stamp,
    );
    entries
}

/// Parse a DNSCrypt `public-resolvers.md` markdown document.
///
/// Unsupported protocols (such as Oblivious DoH `0x05`/`0x85`) and malformed stamps are
/// skipped gracefully without failing the rest of the catalog.
pub fn parse_resolvers_md(md: &str) -> Vec<CatalogResolver> {
    let mut out = Vec::new();
    for entry in parse_markdown_entries(md) {
        let Ok(info) = decode_stamp(&entry.stamp) else {
            continue;
        };
        if info.protocol == "dnscrypt-relay" {
            continue;
        }
        let ipv6 = is_ipv6_addr(info.addr.as_deref());
        out.push(CatalogResolver {
            name: entry.name,
            description: entry.description,
            stamp: entry.stamp,
            protocol: info.protocol,
            addr: info.addr,
            ipv6,
            provider_name: info.provider_name,
            dnssec: info.dnssec,
            no_log: info.no_log,
            no_filter: info.no_filter,
            has_pins: info.has_pins,
        });
    }
    out
}

/// Parse a DNSCrypt `relays.md` markdown document into Anonymized DNSCrypt (`0x81`) relays.
///
/// Non-relay protocols (such as ODoH relays `0x85`) and malformed stamps are skipped.
pub fn parse_relays_md(md: &str) -> Vec<CatalogRelay> {
    let mut out = Vec::new();
    for entry in parse_markdown_entries(md) {
        let Ok(info) = decode_stamp(&entry.stamp) else {
            continue;
        };
        if info.protocol != "dnscrypt-relay" {
            continue;
        }
        let Some(addr) = info.addr else {
            continue;
        };
        let ipv6 = is_ipv6_addr(Some(addr.as_str()));
        out.push(CatalogRelay {
            name: entry.name,
            description: entry.description,
            stamp: entry.stamp,
            addr,
            ipv6,
        });
    }
    out
}

fn starter_entry(name: &str, description: &str, stamp: String) -> CatalogResolver {
    let info = decode_stamp(&stamp).expect("built-in starter stamp must be valid");
    let ipv6 = is_ipv6_addr(info.addr.as_deref());
    CatalogResolver {
        name: name.to_owned(),
        description: description.to_owned(),
        stamp,
        protocol: info.protocol,
        addr: info.addr,
        ipv6,
        provider_name: info.provider_name,
        dnssec: info.dnssec,
        no_log: info.no_log,
        no_filter: info.no_filter,
        has_pins: info.has_pins,
    }
}

/// Return the built-in starter resolver catalog (always available offline).
///
/// Relays are intentionally empty in the built-in catalog to avoid shipping stale relay IPs;
/// call [`sync_catalog`] to fetch the live minisign-verified `relays.md` and full
/// `public-resolvers.md`.
pub fn builtin_catalog() -> DnscryptCatalog {
    let mut resolvers = Vec::new();

    // Verified DNSCrypt resolvers from dnscrypt::DEFAULT_RESOLVERS:
    // [0] Quad9 9.9.9.9:8443, [1] Quad9 149.112.112.112:8443,
    // [3] AdGuard 94.140.14.14:5443, [4] AdGuard 94.140.15.15:5443.
    let dnscrypt_starters: &[(usize, &str, &str)] = &[
        (
            0,
            "quad9-dnscrypt-ip4-filter-pri",
            "Quad9 (anycast) DNSCrypt primary — DNSSEC, no-log, malware filtering",
        ),
        (
            1,
            "quad9-dnscrypt-ip4-filter-alt",
            "Quad9 (anycast) DNSCrypt secondary — DNSSEC, no-log, malware filtering",
        ),
        (
            3,
            "adguard-dns-dnscrypt",
            "AdGuard DNS DNSCrypt primary — DNSSEC, no-log, ad/tracker filtering",
        ),
        (
            4,
            "adguard-dns-dnscrypt-alt",
            "AdGuard DNS DNSCrypt secondary — DNSSEC, no-log, ad/tracker filtering",
        ),
    ];
    for &(idx, name, desc) in dnscrypt_starters {
        if let Some(r) = dnscrypt::DEFAULT_RESOLVERS.get(idx) {
            let stamp =
                encode_dnscrypt_stamp(r.addr, &r.provider_name, r.provider_pk, true, true, false);
            resolvers.push(starter_entry(name, desc, stamp));
        }
    }

    // Verified DoH & DoT starter stamps.
    resolvers.push(starter_entry(
        "quad9-doh-ip4-filter-pri",
        "Quad9 (anycast) DNS-over-HTTPS — DNSSEC, no-log, malware filtering",
        encode_doh_stamp(
            Some("9.9.9.9:443".parse().unwrap()),
            "dns.quad9.net",
            "/dns-query",
            true,
            true,
            false,
        ),
    ));
    resolvers.push(starter_entry(
        "quad9-dot-ip4-filter-pri",
        "Quad9 (anycast) DNS-over-TLS — DNSSEC, no-log, malware filtering",
        encode_dot_stamp(
            Some("9.9.9.9:853".parse().unwrap()),
            "dns.quad9.net",
            true,
            true,
            false,
        ),
    ));
    resolvers.push(starter_entry(
        "cloudflare-doh",
        "Cloudflare (anycast) DNS-over-HTTPS — DNSSEC, no-log, unfiltered",
        encode_doh_stamp(
            Some("1.1.1.1:443".parse().unwrap()),
            "cloudflare-dns.com",
            "/dns-query",
            true,
            true,
            true,
        ),
    ));
    resolvers.push(starter_entry(
        "cloudflare-dot",
        "Cloudflare (anycast) DNS-over-TLS — DNSSEC, no-log, unfiltered",
        encode_dot_stamp(
            Some("1.1.1.1:853".parse().unwrap()),
            "one.one.one.one",
            true,
            true,
            true,
        ),
    ));
    resolvers.push(starter_entry(
        "mullvad-doh",
        "Mullvad DNS-over-HTTPS — DNSSEC, no-log, unfiltered",
        encode_doh_stamp(
            Some("194.242.2.2:443".parse().unwrap()),
            "dns.mullvad.net",
            "/dns-query",
            true,
            true,
            true,
        ),
    ));
    resolvers.push(starter_entry(
        "mullvad-dot",
        "Mullvad DNS-over-TLS — DNSSEC, no-log, unfiltered",
        encode_dot_stamp(
            Some("194.242.2.2:853".parse().unwrap()),
            "dns.mullvad.net",
            true,
            true,
            true,
        ),
    ));
    resolvers.push(starter_entry(
        "adguard-dns-unfiltered-doh",
        "AdGuard Unfiltered DNS-over-HTTPS — DNSSEC, no-log, unfiltered",
        encode_doh_stamp(
            Some("94.140.14.140:443".parse().unwrap()),
            "unfiltered.adguard-dns.com",
            "/dns-query",
            true,
            true,
            true,
        ),
    ));
    resolvers.push(starter_entry(
        "adguard-dns-unfiltered-dot",
        "AdGuard Unfiltered DNS-over-TLS — DNSSEC, no-log, unfiltered",
        encode_dot_stamp(
            Some("94.140.14.140:853".parse().unwrap()),
            "unfiltered.adguard-dns.com",
            true,
            true,
            true,
        ),
    ));
    resolvers.push(starter_entry(
        "controld-unfiltered-doh",
        "Control D Unfiltered DNS-over-HTTPS — DNSSEC, no-log, unfiltered",
        encode_doh_stamp(
            Some("76.76.2.0:443".parse().unwrap()),
            "freedns.controld.com",
            "/p0",
            true,
            true,
            true,
        ),
    ));
    resolvers.push(starter_entry(
        "controld-unfiltered-dot",
        "Control D Unfiltered DNS-over-TLS — DNSSEC, no-log, unfiltered",
        encode_dot_stamp(
            Some("76.76.2.0:853".parse().unwrap()),
            "p0.freedns.controld.com",
            true,
            true,
            true,
        ),
    ));

    DnscryptCatalog {
        source: "builtin".to_owned(),
        synced_at_unix: None,
        verified: true,
        resolvers,
        relays: Vec::new(),
    }
}

/// Load the cached synced catalog from `<state_dir>/dnscrypt/` if present and valid;
/// otherwise fall back to [`builtin_catalog`].
pub fn load_catalog(state_dir: &Path) -> DnscryptCatalog {
    let dir = state_dir.join("dnscrypt");
    let resolvers_path = dir.join("public-resolvers.md");
    let relays_path = dir.join("relays.md");
    let meta_path = dir.join("meta.json");

    let Ok(resolvers_md) = std::fs::read_to_string(&resolvers_path) else {
        return builtin_catalog();
    };
    let Ok(meta_bytes) = std::fs::read(&meta_path) else {
        return builtin_catalog();
    };
    let Ok(meta) = serde_json::from_slice::<CatalogMeta>(&meta_bytes) else {
        return builtin_catalog();
    };
    let resolvers = parse_resolvers_md(&resolvers_md);
    if resolvers.is_empty() {
        return builtin_catalog();
    }
    let relays = std::fs::read_to_string(&relays_path)
        .map(|md| parse_relays_md(&md))
        .unwrap_or_default();

    DnscryptCatalog {
        source: "synced".to_owned(),
        synced_at_unix: Some(meta.synced_at_unix),
        verified: meta.verified,
        resolvers,
        relays,
    }
}

fn validate_catalog_url(url: &str) -> Result<()> {
    let uri: http::Uri = url
        .parse()
        .with_context(|| format!("invalid catalog URL: {url}"))?;
    let scheme = uri.scheme_str().unwrap_or("");
    ensure!(
        scheme == "https" || scheme == "http",
        "catalog URL must use http or https scheme: {url}"
    );
    ensure!(
        uri.host().is_some_and(|h| !h.is_empty()),
        "catalog URL missing host: {url}"
    );
    Ok(())
}

async fn fetch_bounded(client: &reqwest::Client, url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("failed to fetch {url}"))?;
    ensure!(
        resp.status().is_success(),
        "HTTP {} fetching {url}",
        resp.status()
    );
    if let Some(len) = resp.content_length() {
        ensure!(
            len <= max_bytes as u64,
            "response from {url} exceeds {max_bytes} byte cap ({len} bytes)"
        );
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("failed reading response body from {url}"))?
    {
        ensure!(
            buf.len().saturating_add(chunk.len()) <= max_bytes,
            "response from {url} exceeded {max_bytes} byte cap"
        );
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid target path")?;
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    std::fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
    Ok(())
}

/// Fetch, minisign-verify, parse, and atomically persist the official DNSCrypt
/// `public-resolvers.md` and `relays.md` catalogs under `<state_dir>/dnscrypt/`.
pub async fn sync_catalog(
    state_dir: &Path,
    resolvers_url: Option<&str>,
    relays_url: Option<&str>,
) -> Result<DnscryptCatalog> {
    let resolvers_url = resolvers_url.unwrap_or(DEFAULT_RESOLVERS_URL);
    let relays_url = relays_url.unwrap_or(DEFAULT_RELAYS_URL);
    validate_catalog_url(resolvers_url)?;
    validate_catalog_url(relays_url)?;

    let client = reqwest::Client::builder()
        .timeout(CATALOG_HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .context("failed to build HTTP client for DNSCrypt catalog sync")?;

    let resolvers_sig_url = format!("{resolvers_url}.minisig");
    let relays_sig_url = format!("{relays_url}.minisig");

    let (resolvers_bytes, resolvers_sig_bytes, relays_bytes, relays_sig_bytes) = tokio::try_join!(
        fetch_bounded(&client, resolvers_url, MAX_CATALOG_MD_BYTES),
        fetch_bounded(&client, &resolvers_sig_url, MAX_MINISIG_BYTES),
        fetch_bounded(&client, relays_url, MAX_CATALOG_MD_BYTES),
        fetch_bounded(&client, &relays_sig_url, MAX_MINISIG_BYTES),
    )?;

    let resolvers_sig = String::from_utf8(resolvers_sig_bytes)
        .context("public-resolvers.md.minisig is not valid UTF-8")?;
    let relays_sig =
        String::from_utf8(relays_sig_bytes).context("relays.md.minisig is not valid UTF-8")?;

    verify_minisign(&resolvers_bytes, &resolvers_sig, DNSCRYPT_MINISIGN_PUBKEY)
        .context("public-resolvers.md minisign verification failed")?;
    verify_minisign(&relays_bytes, &relays_sig, DNSCRYPT_MINISIGN_PUBKEY)
        .context("relays.md minisign verification failed")?;

    let resolvers_md =
        String::from_utf8(resolvers_bytes).context("public-resolvers.md is not valid UTF-8")?;
    let relays_md = String::from_utf8(relays_bytes).context("relays.md is not valid UTF-8")?;

    let resolvers = parse_resolvers_md(&resolvers_md);
    ensure!(
        !resolvers.is_empty(),
        "synced public-resolvers.md contained no supported resolvers"
    );
    let relays = parse_relays_md(&relays_md);

    let synced_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let meta = CatalogMeta {
        synced_at_unix,
        verified: true,
        resolvers_url: resolvers_url.to_owned(),
        relays_url: relays_url.to_owned(),
    };
    let meta_json = serde_json::to_vec_pretty(&meta)?;

    let dir = state_dir.join("dnscrypt");
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    write_atomic(&dir.join("public-resolvers.md"), resolvers_md.as_bytes())?;
    write_atomic(&dir.join("relays.md"), relays_md.as_bytes())?;
    write_atomic(&dir.join("meta.json"), &meta_json)?;

    Ok(DnscryptCatalog {
        source: "synced".to_owned(),
        synced_at_unix: Some(synced_at_unix),
        verified: true,
        resolvers,
        relays,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Upstream;
    use crate::stamp::encode_dnscrypt_relay_stamp;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn make_minisign_pair(key_id: [u8; 8]) -> (Ed25519KeyPair, String) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut pub_blob = Vec::with_capacity(42);
        pub_blob.extend_from_slice(b"Ed");
        pub_blob.extend_from_slice(&key_id);
        pub_blob.extend_from_slice(kp.public_key().as_ref());
        (kp, STANDARD.encode(pub_blob))
    }

    fn sign_minisign(
        kp: &Ed25519KeyPair,
        key_id: [u8; 8],
        prehashed: bool,
        data: &[u8],
        trusted_comment: &str,
    ) -> String {
        let (alg, primary_sig) = if prehashed {
            let digest = Blake2b512::digest(data);
            (b"ED", kp.sign(&digest))
        } else {
            (b"Ed", kp.sign(data))
        };
        let mut sig_block = Vec::with_capacity(74);
        sig_block.extend_from_slice(alg);
        sig_block.extend_from_slice(&key_id);
        sig_block.extend_from_slice(primary_sig.as_ref());

        let mut global_msg = Vec::with_capacity(64 + trusted_comment.len());
        global_msg.extend_from_slice(primary_sig.as_ref());
        global_msg.extend_from_slice(trusted_comment.as_bytes());
        let global_sig = kp.sign(&global_msg);

        format!(
            "untrusted comment: signature from test key\n{}\ntrusted comment: {}\n{}\n",
            STANDARD.encode(sig_block),
            trusted_comment,
            STANDARD.encode(global_sig.as_ref()),
        )
    }

    #[test]
    fn builtin_catalog_stamps_all_decode_and_parse() {
        let cat = builtin_catalog();
        assert_eq!(cat.source, "builtin");
        assert!(cat.verified);
        assert!(cat.synced_at_unix.is_none());
        assert!(cat.relays.is_empty());
        assert!(cat.resolvers.len() >= 14);

        for r in &cat.resolvers {
            let info = decode_stamp(&r.stamp)
                .with_context(|| format!("decoding built-in resolver {}", r.name))
                .unwrap();
            assert_eq!(info.protocol, r.protocol);
            assert!(
                Upstream::parse(&r.stamp).is_ok(),
                "built-in resolver {} failed Upstream::parse",
                r.name
            );
        }
    }

    #[test]
    fn verify_minisign_prehashed_legacy_and_rejections() {
        // Sanity check the embedded official DNSCrypt pubkey decodes to a valid 42-byte Ed key.
        let official = STANDARD.decode(DNSCRYPT_MINISIGN_PUBKEY).unwrap();
        assert_eq!(official.len(), 42);
        assert_eq!(&official[0..2], b"Ed");

        let key_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let (kp, pubkey_b64) = make_minisign_pair(key_id);
        let body = b"## quad9\nsdns://test\n";
        let comment = "timestamp:1700000000\tfile:public-resolvers.md\thashed";

        // 1. Valid prehashed ("ED") signature
        let sig_ed_pre = sign_minisign(&kp, key_id, true, body, comment);
        verify_minisign(body, &sig_ed_pre, &pubkey_b64).unwrap();

        // 2. Valid legacy ("Ed") signature
        let sig_ed_leg = sign_minisign(&kp, key_id, false, body, comment);
        verify_minisign(body, &sig_ed_leg, &pubkey_b64).unwrap();

        // 3. Wrong key ID rejected
        let wrong_id_sig = sign_minisign(&kp, [9; 8], true, body, comment);
        assert!(verify_minisign(body, &wrong_id_sig, &pubkey_b64).is_err());

        // 4. Tampered body rejected
        assert!(verify_minisign(b"## quad9\nsdns://evil\n", &sig_ed_pre, &pubkey_b64).is_err());
        assert!(verify_minisign(b"## quad9\nsdns://evil\n", &sig_ed_leg, &pubkey_b64).is_err());

        // 5. Tampered trusted comment rejected
        let tampered_comment = sig_ed_pre.replace("public-resolvers.md", "relays.md");
        assert!(verify_minisign(body, &tampered_comment, &pubkey_b64).is_err());

        // 6. Wrong public key rejected
        let (_, other_pub) = make_minisign_pair(key_id);
        assert!(verify_minisign(body, &sig_ed_pre, &other_pub).is_err());
    }

    #[test]
    fn parse_resolvers_and_relays_markdown_skips_odoh() {
        let dc_stamp = encode_dnscrypt_stamp(
            "9.9.9.9:8443".parse().unwrap(),
            "2.dnscrypt-cert.quad9.net",
            [0x55; 32],
            true,
            true,
            false,
        );
        let doh_stamp = encode_doh_stamp(
            Some("1.1.1.1:443".parse().unwrap()),
            "cloudflare-dns.com",
            "/dns-query",
            true,
            true,
            true,
        );
        // ODoH target (0x05)
        let mut odoh = vec![0x05, 0, 0, 0, 0, 0, 0, 0, 0];
        odoh.push(16);
        odoh.extend_from_slice(b"odoh.example.com");
        odoh.push(10);
        odoh.extend_from_slice(b"/dns-query");
        let odoh_stamp = format!("sdns://{}", URL_SAFE_NO_PAD.encode(odoh));

        let resolvers_md = format!(
            "# Public Resolvers\n\n\
             ## quad9-pri\n\n\
             Quad9 anycast\n\
             https://quad9.net\n\n\
             {dc_stamp}\n\n\
             ## odoh-target\n\n\
             Unsupported ODoH target\n\n\
             {odoh_stamp}\n\n\
             ## cloudflare\n\n\
             Cloudflare DoH\n\n\
             {doh_stamp}\n"
        );

        let parsed = parse_resolvers_md(&resolvers_md);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "quad9-pri");
        assert_eq!(parsed[0].protocol, "dnscrypt");
        assert_eq!(parsed[0].description, "Quad9 anycast https://quad9.net");
        assert_eq!(parsed[1].name, "cloudflare");
        assert_eq!(parsed[1].protocol, "doh");
        assert!(parsed[1].no_filter);

        let relay_v4 = encode_dnscrypt_relay_stamp("137.74.223.234:443".parse().unwrap());
        let relay_v6 = encode_dnscrypt_relay_stamp("[2001:db8::1]:443".parse().unwrap());
        let relays_md = format!(
            "## anon-fr\n\nFrench relay\n\n{relay_v4}\n\n\
             ## anon-v6\n\nIPv6 relay\n\n{relay_v6}\n\n\
             ## odoh-relay\n\nShould skip\n\n{odoh_stamp}\n"
        );
        let relays = parse_relays_md(&relays_md);
        assert_eq!(relays.len(), 2);
        assert_eq!(relays[0].name, "anon-fr");
        assert_eq!(relays[0].addr, "137.74.223.234:443");
        assert!(!relays[0].ipv6);
        assert_eq!(relays[1].name, "anon-v6");
        assert!(relays[1].ipv6);
    }

    #[test]
    fn load_catalog_falls_back_to_builtin_and_reads_synced_cache() {
        let dir = std::env::temp_dir().join(format!(
            "warren-dnscrypt-catalog-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        // Missing directory -> builtin fallback
        let fallback = load_catalog(&dir);
        assert_eq!(fallback.source, "builtin");

        // Write synced cache files
        let sub = dir.join("dnscrypt");
        std::fs::create_dir_all(&sub).unwrap();
        let dc_stamp = encode_dnscrypt_stamp(
            "9.9.9.9:8443".parse().unwrap(),
            "2.dnscrypt-cert.quad9.net",
            [0x55; 32],
            true,
            true,
            false,
        );
        let relay_stamp = encode_dnscrypt_relay_stamp("137.74.223.234:443".parse().unwrap());
        std::fs::write(
            sub.join("public-resolvers.md"),
            format!("## cached-quad9\nCached\n\n{dc_stamp}\n"),
        )
        .unwrap();
        std::fs::write(
            sub.join("relays.md"),
            format!("## cached-relay\nRelay\n\n{relay_stamp}\n"),
        )
        .unwrap();
        let meta = CatalogMeta {
            synced_at_unix: 1_700_000_000,
            verified: true,
            resolvers_url: DEFAULT_RESOLVERS_URL.to_owned(),
            relays_url: DEFAULT_RELAYS_URL.to_owned(),
        };
        std::fs::write(sub.join("meta.json"), serde_json::to_vec(&meta).unwrap()).unwrap();

        let loaded = load_catalog(&dir);
        assert_eq!(loaded.source, "synced");
        assert_eq!(loaded.synced_at_unix, Some(1_700_000_000));
        assert!(loaded.verified);
        assert_eq!(loaded.resolvers.len(), 1);
        assert_eq!(loaded.resolvers[0].name, "cached-quad9");
        assert_eq!(loaded.relays.len(), 1);
        assert_eq!(loaded.relays[0].name, "cached-relay");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
