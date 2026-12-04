//! Blocklist parser and decoder tests against committed fixtures.

use std::collections::BTreeSet;
use std::io::Write;

use warren::blocking::fetch::decode;
use warren::blocking::parse::{Entry, Format, Kind, Match, parse};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/lists/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// Reference matcher: is `name` blocked by `entries` (allow wins)?
fn blocked(entries: &[Entry], name: &str) -> bool {
    let hit = |e: &Entry| {
        let d = &*e.domain;
        let sub = name.len() > d.len()
            && name.ends_with(d)
            && name.as_bytes()[name.len() - d.len() - 1] == b'.';
        match e.matching {
            Match::Exact => name == d,
            Match::SubdomainsOnly => sub,
            Match::Suffix => name == d || sub,
        }
    };
    let mut block = false;
    for e in entries.iter().filter(|e| hit(e)) {
        if e.kind == Kind::Allow {
            return false;
        }
        block = true;
    }
    block
}

const HAGEZI: &[(&str, Format)] = &[
    ("hagezi-adblock.txt", Format::Adblock),
    ("hagezi-dnsmasq.txt", Format::Dnsmasq),
    ("hagezi-wildcard-domains.txt", Format::Domains),
    ("hagezi-wildcard-asterisk.txt", Format::Wildcard),
    ("hagezi-hosts.txt", Format::Hosts),
    ("hagezi-rpz.txt", Format::Rpz),
];

#[test]
fn hagezi_formats_agree() {
    let base = parse(&fixture("hagezi-wildcard-domains.txt"), Format::Domains);
    let domains: BTreeSet<String> = base.entries.iter().map(|e| e.domain.to_string()).collect();
    assert!(domains.len() >= 290, "{}", domains.len());
    let has_listed_ancestor = |d: &str| {
        domains
            .iter()
            .any(|o| d.len() > o.len() && d.ends_with(&format!(".{o}")))
    };

    for &(file, fmt) in HAGEZI {
        let p = parse(&fixture(file), fmt);
        assert!(p.stats.skipped.is_empty(), "{file}: {:?}", p.stats.skipped);
        let got: BTreeSet<String> = p.entries.iter().map(|e| e.domain.to_string()).collect();
        assert_eq!(got, domains, "{file} domain set");
        for d in &domains {
            assert!(blocked(&p.entries, &format!("x.{d}")), "{file}: x.{d}");
            let apex = blocked(&p.entries, d);
            if fmt == Format::Wildcard {
                assert_eq!(apex, has_listed_ancestor(d), "{file}: apex {d}");
            } else {
                assert!(apex, "{file}: {d}");
            }
        }
        assert!(!blocked(&p.entries, "example.org"));
    }
}

#[test]
fn every_format_autodetected() {
    let cases: &[(&str, Format)] = &[
        ("hagezi-adblock.txt", Format::Adblock),
        ("hagezi-dnsmasq.txt", Format::Dnsmasq),
        ("hagezi-wildcard-domains.txt", Format::Domains),
        ("hagezi-wildcard-asterisk.txt", Format::Wildcard),
        ("hagezi-hosts.txt", Format::Hosts),
        ("hagezi-rpz.txt", Format::Rpz),
        ("unbound.conf", Format::Unbound),
        ("clash.txt", Format::Clash),
        ("clash.yaml", Format::Clash),
        ("regex.list", Format::Regex),
    ];
    for &(file, want) in cases {
        let text = fixture(file);
        let p = parse(&text, Format::Auto);
        assert_eq!(p.stats.detected, want, "{file}");
        assert_eq!(p.entries, parse(&text, want).entries, "{file}");
    }
}

fn tuples(p: &warren::blocking::parse::Parsed) -> Vec<(&str, Kind, Match)> {
    p.entries
        .iter()
        .map(|e| (&*e.domain, e.kind, e.matching))
        .collect()
}

#[test]
fn unbound_fixture() {
    let p = parse(&fixture("unbound.conf"), Format::Unbound);
    assert_eq!(
        tuples(&p),
        [
            ("ads.example.com", Kind::Block, Match::Suffix),
            ("tracker.example.net", Kind::Block, Match::Suffix),
            ("ok.example.com", Kind::Allow, Match::Suffix),
            ("xn--bcher-kva.example", Kind::Block, Match::Suffix),
        ]
    );
    assert_eq!(p.stats.skipped.get("unbound_local_data"), Some(&1));
}

#[test]
fn clash_fixtures() {
    let p = parse(&fixture("clash.txt"), Format::Clash);
    assert_eq!(
        tuples(&p),
        [
            ("exact.example.com", Kind::Block, Match::Exact),
            ("suffix.example.com", Kind::Block, Match::Suffix),
            ("lead-dot.example.org", Kind::Block, Match::Suffix),
        ]
    );
    assert_eq!(p.stats.skipped.get("clash_unsupported_rule"), Some(&2));
    let y = parse(&fixture("clash.yaml"), Format::Clash);
    assert_eq!(
        tuples(&y),
        [
            ("suffix.example.com", Kind::Block, Match::Suffix),
            ("subs.example.com", Kind::Block, Match::SubdomainsOnly),
            ("exact.example.com", Kind::Block, Match::Exact),
            ("dq.example.org", Kind::Block, Match::Exact),
            ("classical.example.net", Kind::Block, Match::Suffix),
        ]
    );
}

#[test]
fn regex_fixture() {
    let p = parse(&fixture("regex.list"), Format::Regex);
    assert_eq!(p.regexes.len(), 3);
    assert_eq!(p.stats.skipped.get("invalid_regex"), Some(&1));
    assert!(p.entries.is_empty());
}

#[test]
fn hosts_exact_and_local_skips() {
    let p = parse(
        "127.0.0.1 localhost\n::1 ip6-localhost\n0.0.0.0 a.com b.com # c\n",
        Format::HostsExact,
    );
    assert_eq!(
        tuples(&p),
        [
            ("a.com", Kind::Block, Match::Exact),
            ("b.com", Kind::Block, Match::Exact)
        ]
    );
    assert_eq!(p.stats.skipped.get("hosts_local"), Some(&2));
}

fn sample() -> Vec<u8> {
    let mut s = String::from("\u{feff}");
    s.push_str(&fixture("hagezi-adblock.txt"));
    s.into_bytes()
}

#[test]
fn decode_roundtrips() {
    let raw = sample();
    let want = String::from_utf8(raw[3..].to_vec()).unwrap();
    assert_eq!(decode(&raw, 1 << 20).unwrap(), want);

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&raw).unwrap();
    assert_eq!(decode(&gz.finish().unwrap(), 1 << 20).unwrap(), want);

    let zst = zstd::encode_all(&raw[..], 3).unwrap();
    assert_eq!(decode(&zst, 1 << 20).unwrap(), want);

    let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 6);
    xz.write_all(&raw).unwrap();
    assert_eq!(decode(&xz.finish().unwrap(), 1 << 20).unwrap(), want);

    assert_eq!(decode(b"a\xffb", 10).unwrap(), "a\u{fffd}b");
}

#[test]
fn decode_caps_size() {
    // 64 MiB of zeros compresses to a few KiB; must be rejected at a 1 MiB cap.
    let bomb = vec![0u8; 64 << 20];
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(&bomb).unwrap();
    let gz = gz.finish().unwrap();
    assert!(gz.len() < 1 << 20);
    assert!(decode(&gz, 1 << 20).is_err());
    let zst = zstd::encode_all(&bomb[..], 19).unwrap();
    assert!(decode(&zst, 1 << 20).is_err());
    let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 6);
    xz.write_all(&bomb).unwrap();
    assert!(decode(&xz.finish().unwrap(), 1 << 20).is_err());
    assert!(decode(&[b'a'; 11], 10).is_err());
    assert!(decode(&[b'a'; 10], 10).is_ok());
}
