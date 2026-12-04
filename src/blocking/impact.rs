//! "What would this break?": replay `(client, name)` pairs from query history through two
//! blockers (the live one and a candidate built from it) and aggregate the differences.
//!
//! Off the hot path: the candidate is a separate [`Blocker`] (lists shared with the live
//! table via [`Blocker::copy_lists_from`], then the change applied through the normal
//! rebuild), and both are queried with the same [`Blocker::check`] the resolver uses, so the
//! verdicts are exactly the matcher's. Nothing here touches the live table.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::Serialize;

use super::{BlockDecision, Blocker};

/// One history row: distinct client + name with counts over the window.
#[derive(Debug, Clone)]
pub struct Pair {
    pub client: IpAddr,
    pub name: String,
    pub queries: u64,
    /// Queries answered by a rewrite (decided before blocking, so never affected).
    pub rewritten: u64,
}

/// `block` = newly blocked by the candidate, `unblock` = blocked now, allowed by the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Block,
    Unblock,
}

#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct Totals {
    pub queries: u64,
    /// Distinct (client, name) pairs.
    pub pairs: u64,
    pub clients: u64,
    /// Distinct registrable domains.
    pub domains: u64,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ClientImpact {
    pub client: String,
    /// Device name (devices plugin), when known.
    pub name: Option<String>,
    pub group: Option<String>,
    pub blocked_queries: u64,
    pub unblocked_queries: u64,
    /// Affected registrable domains, busiest first (at most 20).
    pub domains: Vec<DomainCount>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DomainCount {
    pub domain: String,
    pub effect: Effect,
    pub queries: u64,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DomainImpact {
    /// Registrable domain (eTLD+1, public suffix list), or the name itself.
    pub domain: String,
    pub effect: Effect,
    pub queries: u64,
    pub clients: u64,
    /// Affected names under the domain, busiest first (at most 10).
    pub names: Vec<String>,
    /// Candidate rule that decides it (`block`) or the live rule that stops applying (`unblock`).
    pub rule: Option<String>,
    pub source: Option<String>,
    /// Groups the affected clients are in.
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Warning {
    pub domain: String,
    pub effect: Effect,
    pub client: String,
    pub client_name: Option<String>,
    pub queries: u64,
    /// e.g. `smarttv would block youtube.com on Living Room TV, 1,204 queries`.
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct Report {
    pub newly_blocked: Totals,
    pub newly_unblocked: Totals,
    /// Pairs and queries replayed (rewrite-only pairs are skipped).
    pub pairs_scanned: u64,
    pub queries_scanned: u64,
    /// Clients with any change, most affected first.
    pub by_client: Vec<ClientImpact>,
    /// Affected registrable domains, most queries first.
    pub by_domain: Vec<DomainImpact>,
    /// Single client + domain combinations at or above the heavy-hitter threshold.
    pub warnings: Vec<Warning>,
}

/// Registrable domain of `name` (eTLD+1 over the ICANN section of the public suffix list, so
/// `x.googleapis.com` groups under `googleapis.com`; falls back to the name).
pub fn registrable(name: &str) -> String {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    // Longest suffix of `n` that is itself an ICANN public suffix, then one more label.
    let mut best: Option<usize> = None;
    let mut start = Some(0);
    while let Some(i) = start {
        let t = &n[i..];
        if psl::suffix(t.as_bytes())
            .is_some_and(|s| s.as_bytes() == t.as_bytes() && s.typ() == Some(psl::Type::Icann))
        {
            best = Some(i);
            break;
        }
        start = t.find('.').map(|d| i + d + 1);
    }
    match best {
        Some(0) | None => n,
        Some(i) => {
            let head = &n[..i - 1];
            let from = head.rfind('.').map_or(0, |d| d + 1);
            n[from..].to_string()
        }
    }
}

/// `1204` -> `1,204`.
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[derive(Default)]
struct DomAcc {
    queries: u64,
    clients: BTreeMap<IpAddr, u64>,
    names: HashMap<String, u64>,
    rule: Option<(String, String)>,
    groups: std::collections::BTreeSet<String>,
}

/// Incremental accumulator: feed pages with [`Sim::add`], then [`Sim::finish`].
pub struct Sim {
    live: Blocker,
    cand: Blocker,
    groups: HashMap<IpAddr, Option<String>>,
    doms: HashMap<(String, Effect), DomAcc>,
    pairs_scanned: u64,
    queries_scanned: u64,
    pairs_changed: [u64; 2],
}

fn blocked(d: &BlockDecision) -> Option<(String, String)> {
    match d {
        // The matcher reports a group's own block rules as `blocked`.
        BlockDecision::Blocked {
            rule,
            source,
            group,
        } if source == "blocked" => Some((rule.clone(), format!("group:{group}"))),
        BlockDecision::Blocked { rule, source, .. } => Some((rule.clone(), source.clone())),
        _ => None,
    }
}

impl Sim {
    pub fn new(live: Blocker, cand: Blocker) -> Self {
        Self {
            live,
            cand,
            groups: HashMap::new(),
            doms: HashMap::new(),
            pairs_scanned: 0,
            queries_scanned: 0,
            pairs_changed: [0; 2],
        }
    }

    pub fn add(&mut self, p: &Pair) {
        let q = p.queries.saturating_sub(p.rewritten);
        if q == 0 {
            return;
        }
        self.pairs_scanned += 1;
        self.queries_scanned += q;
        let live = &self.live;
        let group = self
            .groups
            .entry(p.client)
            .or_insert_with(|| live.group_for(p.client))
            .clone();
        let a = blocked(&self.live.check(group.as_deref(), &p.name));
        let b = blocked(&self.cand.check(group.as_deref(), &p.name));
        let (effect, rule) = match (a, b) {
            (None, Some(r)) => (Effect::Block, r),
            (Some(r), None) => (Effect::Unblock, r),
            _ => return,
        };
        self.pairs_changed[effect as usize] += 1;
        let d = self.doms.entry((registrable(&p.name), effect)).or_default();
        d.queries += q;
        *d.clients.entry(p.client).or_default() += q;
        *d.names
            .entry(p.name.trim_end_matches('.').to_ascii_lowercase())
            .or_default() += q;
        if let Some(g) = group {
            d.groups.insert(g);
        }
        d.rule.get_or_insert(rule);
    }

    pub fn pairs_scanned(&self) -> u64 {
        self.pairs_scanned
    }

    /// `names`: client IP -> device name. `heavy`: warning threshold (queries per client + domain).
    pub fn finish(self, names: &HashMap<IpAddr, String>, heavy: u64, label: &str) -> Report {
        let mut r = Report {
            pairs_scanned: self.pairs_scanned,
            queries_scanned: self.queries_scanned,
            ..Default::default()
        };
        let mut per_client: BTreeMap<IpAddr, (u64, u64, Vec<DomainCount>)> = BTreeMap::new();
        let mut totals_clients: [std::collections::BTreeSet<IpAddr>; 2] = Default::default();
        for ((domain, effect), d) in &self.doms {
            let t = if *effect == Effect::Block {
                &mut r.newly_blocked
            } else {
                &mut r.newly_unblocked
            };
            t.queries += d.queries;
            t.domains += 1;
            for (ip, q) in &d.clients {
                totals_clients[*effect as usize].insert(*ip);
                let c = per_client.entry(*ip).or_default();
                if *effect == Effect::Block {
                    c.0 += q
                } else {
                    c.1 += q
                }
                c.2.push(DomainCount {
                    domain: domain.clone(),
                    effect: *effect,
                    queries: *q,
                });
                if *q >= heavy {
                    let who = names.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                    let verb = if *effect == Effect::Block {
                        "block"
                    } else {
                        "unblock"
                    };
                    r.warnings.push(Warning {
                        domain: domain.clone(),
                        effect: *effect,
                        client: ip.to_string(),
                        client_name: names.get(ip).cloned(),
                        queries: *q,
                        message: format!(
                            "{label} would {verb} {domain} on {who}, {} queries",
                            thousands(*q)
                        ),
                    });
                }
            }
            let mut ns: Vec<(&String, &u64)> = d.names.iter().collect();
            ns.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            r.by_domain.push(DomainImpact {
                domain: domain.clone(),
                effect: *effect,
                queries: d.queries,
                clients: d.clients.len() as u64,
                names: ns.into_iter().take(10).map(|(n, _)| n.clone()).collect(),
                rule: d.rule.as_ref().map(|r| r.0.clone()),
                source: d.rule.as_ref().map(|r| r.1.clone()),
                groups: d.groups.iter().cloned().collect(),
            });
        }
        r.newly_blocked.pairs = self.pairs_changed[0];
        r.newly_unblocked.pairs = self.pairs_changed[1];
        r.newly_blocked.clients = totals_clients[0].len() as u64;
        r.newly_unblocked.clients = totals_clients[1].len() as u64;
        r.by_domain
            .sort_by(|a, b| b.queries.cmp(&a.queries).then(a.domain.cmp(&b.domain)));
        r.warnings
            .sort_by(|a, b| b.queries.cmp(&a.queries).then(a.domain.cmp(&b.domain)));
        r.by_client = per_client
            .into_iter()
            .map(|(ip, (b, u, mut ds))| {
                ds.sort_by(|a, b| b.queries.cmp(&a.queries).then(a.domain.cmp(&b.domain)));
                ds.truncate(20);
                ClientImpact {
                    client: ip.to_string(),
                    name: names.get(&ip).cloned(),
                    group: self.groups.get(&ip).cloned().flatten(),
                    blocked_queries: b,
                    unblocked_queries: u,
                    domains: ds,
                }
            })
            .collect();
        r.by_client.sort_by(|a, b| {
            (b.blocked_queries + b.unblocked_queries)
                .cmp(&(a.blocked_queries + a.unblocked_queries))
                .then(a.client.cmp(&b.client))
        });
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::parse::{Format, parse};
    use crate::config::BlockingConfig;

    fn cfg(block: &str) -> BlockingConfig {
        crate::config::parse_jsonc(&format!(
            r#"{{ "groups": [
                {{ "name": "lan", "clients": ["10.0.0.0/24"], "lists": ["ads"], "allow": ["ok.ads.test"], "block": [{block}] }},
                {{ "name": "kids", "clients": ["10.0.1.0/24"], "lists": [] }}
            ] }}"#
        ), "t")
        .unwrap()
    }

    fn pair(c: &str, n: &str, q: u64) -> Pair {
        Pair {
            client: c.parse().unwrap(),
            name: n.into(),
            queries: q,
            rewritten: 0,
        }
    }

    #[test]
    fn diff_block_and_unblock_with_registrable_domains() {
        let live = Blocker::new(&cfg(r#""old.example.com""#));
        live.set_list("ads", parse("tracker.ads.test\n", Format::Auto));
        // Candidate: a new list for lan, and the group rule `old.example.com` removed.
        let cand = Blocker::new(&cfg(""));
        cand.copy_lists_from(&live);
        let mut tv = cfg("");
        tv.groups[0].lists.push("smarttv".into());
        cand.set_groups(&tv.groups);
        cand.set_list("smarttv", parse("youtube.com\n", Format::Auto));

        let mut s = Sim::new(live, cand);
        for p in [
            pair("10.0.0.5", "www.youtube.com", 1204),
            pair("10.0.0.5", "i.ytimg.youtube.com", 6),
            pair("10.0.0.6", "youtube.com", 3),
            pair("10.0.1.9", "youtube.com", 50), // kids: list not applied
            pair("10.0.0.5", "a.old.example.com", 7),
            pair("10.0.0.5", "tracker.ads.test", 9), // blocked on both sides
            pair("10.0.0.5", "ok.ads.test", 9),      // allowed on both sides
            Pair {
                client: "10.0.0.5".parse().unwrap(),
                name: "rw.youtube.com".into(),
                queries: 4,
                rewritten: 4,
            },
        ] {
            s.add(&p);
        }
        let names = HashMap::from([("10.0.0.5".parse().unwrap(), "Living Room TV".to_string())]);
        let r = s.finish(&names, 1000, "smarttv");
        assert_eq!(r.pairs_scanned, 7);
        assert_eq!(
            (
                r.newly_blocked.queries,
                r.newly_blocked.pairs,
                r.newly_blocked.clients,
                r.newly_blocked.domains
            ),
            (1213, 3, 2, 1)
        );
        assert_eq!(
            (r.newly_unblocked.queries, r.newly_unblocked.domains),
            (7, 1)
        );
        let yt = &r.by_domain[0];
        assert_eq!(
            (yt.domain.as_str(), yt.effect, yt.queries, yt.clients),
            ("youtube.com", Effect::Block, 1213, 2)
        );
        assert_eq!(
            yt.names,
            ["www.youtube.com", "i.ytimg.youtube.com", "youtube.com"]
        );
        assert_eq!(yt.source.as_deref(), Some("list:smarttv"));
        assert_eq!(
            (
                r.by_domain[1].domain.as_str(),
                r.by_domain[1].source.as_deref()
            ),
            ("example.com", Some("group:lan"))
        );
        assert_eq!(r.warnings.len(), 1);
        assert_eq!(
            r.warnings[0].message,
            "smarttv would block youtube.com on Living Room TV, 1,210 queries"
        );
        assert_eq!(r.by_client[0].name.as_deref(), Some("Living Room TV"));
        assert_eq!(
            (
                r.by_client[0].blocked_queries,
                r.by_client[0].unblocked_queries
            ),
            (1210, 7)
        );
        assert_eq!(r.by_client[0].group.as_deref(), Some("lan"));
    }

    #[test]
    fn helpers() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(1204), "1,204");
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(registrable("a.b.example.co.uk."), "example.co.uk");
        assert_eq!(registrable("voilatile-pa.googleapis.com"), "googleapis.com");
        assert_eq!(registrable("x.y.github.io"), "github.io");
        assert_eq!(registrable("co.uk"), "co.uk");
        assert_eq!(registrable("nas.lan"), "nas.lan");
        assert_eq!(registrable("localhost"), "localhost");
    }
}
