//! Pure-Rust threat heuristics engine: Shannon entropy, DGA/tunneling scoring,
//! IDN/punycode homograph detection, and high-risk TLD checks.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use warren_plugin_sdk::{in_zone, norm};

use crate::config::{Cfg, Mode, Net};

pub const QTYPE_NULL: u16 = 10;
pub const QTYPE_TXT: u16 = 16;

/// Benign reverse-DNS and local suffixes skipped by threat heuristics.
const BENIGN_INFRA_SUFFIXES: &[&str] = &[
    "in-addr.arpa",
    "ip6.arpa",
    "home.arpa",
    "local",
    "lan",
    "localhost",
];

/// Benign service / email-authentication labels skipped by threat heuristics.
const BENIGN_SERVICE_LABELS: &[&str] = &[
    "_dmarc",
    "_domainkey",
    "_acme-challenge",
    "_spf",
    "_mta-sts",
    "_bimi",
    "_tcp",
    "_udp",
    "_dns-sd",
    "_services",
];

/// Well-known CDN / cloud suffixes with high-entropy hostnames exempt from entropy/DGA/tunneling checks.
const BENIGN_CDN_SUFFIXES: &[&str] = &[
    "cloudfront.net",
    "amazonaws.com",
    "akamaiedge.net",
    "akamaihd.net",
    "akadns.net",
    "edgekey.net",
    "edgesuite.net",
    "fastly.net",
    "azureedge.net",
    "googleusercontent.com",
    "1e100.net",
    "trafficmanager.net",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Tunneling,
    Dga,
    Homograph,
    HighRiskTld,
}

impl Category {
    pub const ALL: [Category; 4] = [
        Category::Tunneling,
        Category::Dga,
        Category::Homograph,
        Category::HighRiskTld,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Tunneling => "tunneling",
            Category::Dga => "dga",
            Category::Homograph => "homograph",
            Category::HighRiskTld => "high_risk_tld",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Category::Tunneling => 0,
            Category::Dga => 1,
            Category::Homograph => 2,
            Category::HighRiskTld => 3,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tunneling" => Some(Category::Tunneling),
            "dga" => Some(Category::Dga),
            "homograph" => Some(Category::Homograph),
            "high_risk_tld" => Some(Category::HighRiskTld),
            _ => None,
        }
    }
}

/// Outcome of running static heuristics on one domain/qtype.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub domain: String,
    pub flagged: bool,
    pub category: Option<Category>,
    pub entropy: f64,
    pub score: f64,
    pub reasons: Vec<String>,
    /// True when the query has elevated label/subdomain entropy worth counting in per-client tunneling windows.
    #[serde(skip)]
    pub high_entropy_signal: bool,
    /// True when the domain is exempt from TXT/tunneling burst counting (allowlisted or benign infra).
    #[serde(skip)]
    pub exempt: bool,
}

/// Compute Shannon entropy in bits per byte (`0.0..=8.0`). Zero heap allocations.
pub fn shannon_entropy(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            h -= p * p.log2();
        }
    }
    if h == -0.0 { 0.0 } else { h }
}

/// Compute `(digit_ratio, hex_ratio)` over ASCII alphanumeric characters in `s`.
pub fn digit_hex_ratio(s: &str) -> (f64, f64) {
    let mut alnum = 0u32;
    let mut digits = 0u32;
    let mut hex = 0u32;
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() {
            alnum += 1;
            if b.is_ascii_digit() {
                digits += 1;
                hex += 1;
            } else if matches!(b, b'a'..=b'f' | b'A'..=b'F') {
                hex += 1;
            }
        }
    }
    if alnum == 0 {
        return (0.0, 0.0);
    }
    let n = f64::from(alnum);
    (f64::from(digits) / n, f64::from(hex) / n)
}

/// Compute `(max_consonant_run, vowel_ratio)` over ASCII alphabetic characters in `s`.
pub fn consonant_run_and_vowel_ratio(s: &str) -> (usize, f64) {
    let mut alpha = 0u32;
    let mut vowels = 0u32;
    let mut cur_run = 0usize;
    let mut max_run = 0usize;
    for b in s.bytes() {
        let lower = b.to_ascii_lowercase();
        if lower.is_ascii_alphabetic() {
            alpha += 1;
            if matches!(lower, b'a' | b'e' | b'i' | b'o' | b'u') {
                vowels += 1;
                cur_run = 0;
            } else {
                cur_run += 1;
                if cur_run > max_run {
                    max_run = cur_run;
                }
            }
        } else {
            cur_run = 0;
        }
    }
    let ratio = if alpha == 0 {
        0.0
    } else {
        f64::from(vowels) / f64::from(alpha)
    };
    (max_run, ratio)
}

/// True if `qtype` is TXT (16) or NULL (10), commonly abused for DNS tunneling.
#[inline]
pub fn is_txt_or_null(qtype: u16) -> bool {
    qtype == QTYPE_TXT || qtype == QTYPE_NULL
}

/// True for benign reverse-DNS, local LAN, and email/service labels.
pub fn is_benign_infra(norm_domain: &str, labels: &[&str]) -> bool {
    if BENIGN_INFRA_SUFFIXES
        .iter()
        .any(|s| in_zone(norm_domain, s))
    {
        return true;
    }
    labels.iter().any(|l| BENIGN_SERVICE_LABELS.contains(l))
}

/// True for well-known CDN/cloud suffixes that legitimately emit random-looking host labels.
pub fn is_benign_cdn(norm_domain: &str) -> bool {
    BENIGN_CDN_SUFFIXES.iter().any(|s| in_zone(norm_domain, s))
}

/// Compiled threat detector built from [`Cfg`].
#[derive(Debug, Clone)]
pub struct Detector {
    pub cfg: Cfg,
    high_risk_tlds: HashSet<String>,
    allow_domains: Vec<String>,
    allow_clients: Vec<Net>,
}

impl Detector {
    pub fn try_new(cfg: Cfg) -> Result<Self, String> {
        let allow_clients = cfg.validate()?;
        let high_risk_tlds = cfg
            .high_risk_tlds
            .iter()
            .map(|t| t.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        let allow_domains = cfg
            .allow_domains
            .iter()
            .map(|d| norm(d.trim()))
            .filter(|d| !d.is_empty())
            .collect();
        Ok(Self {
            cfg,
            high_risk_tlds,
            allow_domains,
            allow_clients,
        })
    }

    pub fn is_client_allowed(&self, client: &str) -> bool {
        if self.allow_clients.is_empty() {
            return false;
        }
        client
            .parse::<IpAddr>()
            .is_ok_and(|ip| self.allow_clients.iter().any(|net| net.contains(&ip)))
    }

    pub fn is_client_ip_allowed(&self, ip: &IpAddr) -> bool {
        self.allow_clients.iter().any(|net| net.contains(ip))
    }

    pub fn is_domain_allowed(&self, norm_domain: &str) -> bool {
        self.allow_domains.iter().any(|z| in_zone(norm_domain, z))
    }

    /// Evaluate a domain for alerts / `check` control calls.
    pub fn evaluate(&self, domain: &str, qtype: u16) -> CheckResult {
        self.evaluate_inner(domain, qtype, self.cfg.alert_punycode)
    }

    /// Hot-path `request-block` decision. Returns `Some(CheckResult)` when the query should be blocked.
    pub fn should_block(&self, domain: &str, qtype: u16, client: &str) -> Option<CheckResult> {
        if self.cfg.mode != Mode::Block || self.is_client_allowed(client) {
            return None;
        }
        let res = self.evaluate_inner(domain, qtype, self.cfg.block_punycode);
        res.flagged.then_some(res)
    }

    fn evaluate_inner(&self, raw_domain: &str, qtype: u16, check_punycode: bool) -> CheckResult {
        let domain = norm(raw_domain.trim());
        if domain.is_empty() {
            return CheckResult {
                domain,
                flagged: false,
                category: None,
                entropy: 0.0,
                score: 0.0,
                reasons: vec![],
                high_entropy_signal: false,
                exempt: true,
            };
        }

        let labels: Vec<&str> = domain.split('.').filter(|l| !l.is_empty()).collect();
        if labels.len() < 2 {
            let entropy = round4(labels.first().map_or(0.0, |l| shannon_entropy(l)));
            return CheckResult {
                domain,
                flagged: false,
                category: None,
                entropy,
                score: 0.0,
                reasons: vec![],
                high_entropy_signal: false,
                exempt: true,
            };
        }

        if self.is_domain_allowed(&domain) || is_benign_infra(&domain, &labels) {
            let entropy = round4(max_non_tld_entropy(&labels));
            return CheckResult {
                domain,
                flagged: false,
                category: None,
                entropy,
                score: 0.0,
                reasons: vec![],
                high_entropy_signal: false,
                exempt: true,
            };
        }

        let mut reasons: Vec<String> = Vec::new();
        let mut best: Option<(Category, f64)> = None;
        let mut consider = |cat: Category, score: f64| {
            let replace = match best {
                None => true,
                Some((cur_cat, cur_score)) => {
                    score > cur_score + 1e-9
                        || ((score - cur_score).abs() <= 1e-9 && cat.index() < cur_cat.index())
                }
            };
            if replace {
                best = Some((cat, score));
            }
        };

        // 1. IDN / Punycode homograph detection.
        if check_punycode {
            let mut puny_count = 0usize;
            let mut ascii_count = 0usize;
            let mut mixed_script = false;
            let mut puny_labels: Vec<&str> = Vec::new();
            for &lbl in &labels {
                if let Some(rest) = lbl.strip_prefix("xn--") {
                    puny_count += 1;
                    puny_labels.push(lbl);
                    // RFC 3492: a non-empty prefix before the last '-' means ASCII + non-ASCII are mixed in one label.
                    if let Some((basic, _)) = rest.rsplit_once('-')
                        && !basic.is_empty()
                    {
                        mixed_script = true;
                    }
                } else {
                    ascii_count += 1;
                }
            }
            if puny_count > 0 {
                let score = if mixed_script {
                    0.95
                } else if ascii_count > 0 {
                    0.85
                } else {
                    0.75
                };
                let kind = if mixed_script {
                    "mixed-script punycode homograph"
                } else if ascii_count > 0 {
                    "mixed ASCII + punycode IDN"
                } else {
                    "punycode IDN"
                };
                reasons.push(format!("{kind} label(s): {}", puny_labels.join(", ")));
                consider(Category::Homograph, score);
            }
        }

        // 2. High-risk TLD check.
        let tld = labels[labels.len() - 1];
        if self.high_risk_tlds.contains(tld) {
            reasons.push(format!("high-risk TLD '.{tld}'"));
            consider(Category::HighRiskTld, 0.70);
        }

        // 3. DNS Tunneling & DGA heuristics (skipped for benign CDN suffixes).
        let mut max_entropy = max_non_tld_entropy(&labels);
        let mut high_entropy_signal = false;

        if !is_benign_cdn(&domain) {
            let min_len = self.cfg.min_label_len;
            let ent_thresh = self.cfg.entropy_threshold;
            let txt_bonus: f64 = if is_txt_or_null(qtype) { 0.05 } else { 0.0 };

            // 3a. Excessive total QNAME length.
            if domain.len() >= self.cfg.max_qname_len {
                high_entropy_signal = true;
                reasons.push(format!(
                    "QNAME length {} >= max_qname_len {}",
                    domain.len(),
                    self.cfg.max_qname_len
                ));
                consider(Category::Tunneling, (0.90 + txt_bonus).min(1.0));
            }

            // 3b. Subdomain labels (labels before registrable sld.tld) -> DNS tunneling.
            let sub_labels = &labels[..labels.len() - 2];
            if !sub_labels.is_empty() {
                let mut sub_flagged = false;
                for &lbl in sub_labels {
                    let e = shannon_entropy(lbl);
                    if e > max_entropy {
                        max_entropy = e;
                    }
                    let (dig_r, hex_r) = digit_hex_ratio(lbl);
                    let (cons_run, vowel_r) = consonant_run_and_vowel_ratio(lbl);

                    let algorithmic = vowel_r < 0.22
                        || cons_run >= 5
                        || dig_r >= 0.25
                        || hex_r >= 0.90
                        || e >= ent_thresh + 0.35;

                    // Track elevated-entropy subdomain queries for per-client sliding-window bursts.
                    if lbl.len() >= min_len.min(12)
                        && (e >= ent_thresh || (e >= (ent_thresh - 0.3).max(3.2) && algorithmic))
                    {
                        high_entropy_signal = true;
                    }

                    if lbl.len() >= min_len {
                        let hex_encoded =
                            hex_r >= 0.95 && dig_r >= 0.20 && e >= (ent_thresh - 0.35).max(3.0);

                        if (e >= ent_thresh && algorithmic) || hex_encoded {
                            high_entropy_signal = true;
                            sub_flagged = true;
                            let score =
                                (0.85 + ((e - ent_thresh).max(0.0) * 0.10) + txt_bonus).min(1.0);
                            reasons.push(format!(
                                "high-entropy subdomain label (len={}, entropy={e:.2}, digits={:.0}%, vowels={:.0}%, max_consonants={cons_run})",
                                lbl.len(),
                                dig_r * 100.0,
                                vowel_r * 100.0
                            ));
                            consider(Category::Tunneling, score);
                            break;
                        }
                    }
                }

                // Multi-label chunked payload (e.g., 4x10-char hex/base32 subdomain chunks).
                if !sub_flagged && sub_labels.len() >= 2 {
                    let combined: String = sub_labels.concat();
                    let ce = shannon_entropy(&combined);
                    if ce > max_entropy {
                        max_entropy = ce;
                    }
                    let (dig_r, hex_r) = digit_hex_ratio(&combined);
                    let (cons_run, vowel_r) = consonant_run_and_vowel_ratio(&combined);
                    let hex_encoded =
                        hex_r >= 0.95 && dig_r >= 0.20 && ce >= (ent_thresh - 0.35).max(3.0);
                    let algorithmic = vowel_r < 0.22
                        || cons_run >= 5
                        || dig_r >= 0.25
                        || hex_r >= 0.90
                        || ce >= ent_thresh + 0.35;
                    if combined.len() >= min_len.saturating_mul(2)
                        && ((ce >= ent_thresh && algorithmic) || hex_encoded)
                    {
                        high_entropy_signal = true;
                        let score = (0.88 + txt_bonus).min(1.0);
                        reasons.push(format!(
                            "chunked high-entropy subdomain payload ({} labels, len={}, entropy={ce:.2})",
                            sub_labels.len(),
                            combined.len()
                        ));
                        consider(Category::Tunneling, score);
                    }
                }
            }

            // 3c. Registrable SLD (second-level domain) -> DGA detection.
            let sld = labels[labels.len() - 2];
            let sld_e = shannon_entropy(sld);
            if sld_e > max_entropy {
                max_entropy = sld_e;
            }
            let (dig_r, hex_r) = digit_hex_ratio(sld);
            let (cons_run, vowel_r) = consonant_run_and_vowel_ratio(sld);
            if sld.len() >= min_len.min(12) && sld_e >= ent_thresh {
                high_entropy_signal = true;
            }
            if sld.len() >= min_len {
                let hex_encoded =
                    hex_r >= 0.95 && dig_r >= 0.20 && sld_e >= (ent_thresh - 0.35).max(3.0);
                let algorithmic = vowel_r < 0.22
                    || cons_run >= 5
                    || dig_r >= 0.25
                    || hex_r >= 0.90
                    || sld_e >= ent_thresh + 0.45;
                if (sld_e >= ent_thresh && algorithmic) || hex_encoded {
                    high_entropy_signal = true;
                    let score = (0.80 + ((sld_e - ent_thresh).max(0.0) * 0.15)).min(0.98);
                    reasons.push(format!(
                        "DGA-like domain label (len={}, entropy={sld_e:.2}, digits={:.0}%, vowels={:.0}%, max_consonants={cons_run})",
                        sld.len(),
                        dig_r * 100.0,
                        vowel_r * 100.0
                    ));
                    consider(Category::Dga, score);
                }
            }
        }

        let (category, score) = match best {
            Some((c, s)) => (Some(c), round4(s)),
            None => (None, 0.0),
        };

        CheckResult {
            domain,
            flagged: category.is_some(),
            category,
            entropy: round4(max_entropy),
            score,
            reasons,
            high_entropy_signal,
            exempt: false,
        }
    }
}

fn max_non_tld_entropy(labels: &[&str]) -> f64 {
    let end = labels.len().saturating_sub(1).max(1);
    labels[..end]
        .iter()
        .map(|l| shannon_entropy(l))
        .fold(0.0f64, f64::max)
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}
