//! Local, text-only AdGuard upstream rules import. No paths or URLs are read here.
use std::collections::BTreeMap;

use crate::config::{AdguardMatch, ForwarderConfig};
use anyhow::{Context, Result, ensure};
use serde_json::json;

/// Produce a config fragment; omit default servers when the input sets none.
pub fn snippet(text: &str, bootstrap: &[String]) -> Result<String> {
    let mut defaults = Vec::new();
    let mut routes = BTreeMap::<(String, AdguardMatch), Vec<String>>::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parse = || -> Result<()> {
            let (domains, targets) = if let Some(rest) = line.strip_prefix("[/") {
                let (d, t) = rest
                    .split_once("/]")
                    .context("missing /] in domain selector")?;
                (Some(d), t)
            } else {
                (None, line)
            };
            let exception = targets.trim() == "#" && domains.is_some();
            let mut servers = Vec::new();
            if !exception {
                for target in targets.split_whitespace() {
                    ensure!(target != "#", "# must be the only target");
                    crate::upstream::Upstream::parse(target)?;
                    servers.push(target.to_owned());
                }
                ensure!(!servers.is_empty(), "missing upstream target");
            }
            if let Some(domains) = domains {
                for domain in domains.split('/') {
                    let (zone, mode) = if domain.is_empty() {
                        ("", AdguardMatch::SingleLabel)
                    } else if let Some(z) = domain.strip_prefix("*.") {
                        (z, AdguardMatch::Subdomains)
                    } else {
                        (domain, AdguardMatch::Suffix)
                    };
                    let zone = zone.strip_suffix('.').unwrap_or(zone).to_ascii_lowercase();
                    if mode != AdguardMatch::SingleLabel {
                        ensure!(
                            zone.len() <= 253
                                && zone.split('.').all(|l| !l.is_empty()
                                    && l.len() <= 63
                                    && l.bytes()
                                        .all(|b| b.is_ascii_alphanumeric()
                                            || matches!(b, b'-' | b'_'))),
                            "invalid domain selector: {domain}"
                        );
                    }
                    let key = (zone, mode);
                    if let Some(old) = routes.get(&key) {
                        ensure!(
                            old.is_empty() == exception,
                            "conflicting default exception and upstream targets"
                        );
                    }
                    routes
                        .entry(key)
                        .or_default()
                        .extend(servers.iter().cloned());
                }
            } else {
                defaults.extend(servers);
            }
            Ok(())
        };
        parse().with_context(|| format!("upstream rules line {}", i + 1))?;
    }
    let forwarders: Vec<_> = routes
        .into_iter()
        .map(|((zone, mode), servers)| ForwarderConfig {
            zone,
            adguard: Some(mode),
            servers,
        })
        .collect();
    let mut obj = json!({});
    if !forwarders.is_empty() {
        obj["forwarders"] = json!(forwarders);
    }
    if !defaults.is_empty() {
        obj["upstream"] = json!({"servers": defaults});
    }
    if !bootstrap.is_empty() {
        obj["upstream"]["bootstrap_servers"] = json!(bootstrap);
    }
    Ok(serde_json::to_string_pretty(&obj)?)
}
