//! Optional peer warming. Never import answers, cache keys, clients or routing context.
use super::*;
use serde::Deserialize;

// Fits the existing 4 KiB parity response limit even with maximum length hosts.
const MAX_HINTS: usize = 10;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmHint {
    name: String,
    qtype: AddressType,
}

#[derive(Serialize, Deserialize)]
enum AddressType {
    A,
    #[serde(rename = "AAAA")]
    Aaaa,
}

impl Resolver {
    fn sharing(&self, rt: &Runtime) -> bool {
        rt.cfg.cache.enabled
            && rt.cfg.cache.predictive.enabled
            && rt.cfg.cache.predictive.share_popularity
            && !self.inner.sandbox
            && self.inner.hot.is_empty_fast()
            && rt.views.is_empty()
            && rt.group_pools.is_empty()
            && rt.cfg.upstream.ecs.is_none()
    }

    /// No client context travels with hints. Require the default route and a pass
    /// under every local group, including when the sender's policy differs.
    fn hint_query(&self, rt: &Runtime, hint: &WarmHint) -> Option<Query> {
        let name = hint.name.as_str();
        let ty = match hint.qtype {
            AddressType::A => RecordType::A,
            AddressType::Aaaa => RecordType::AAAA,
        };
        if !warren_config::PredictiveConfig::valid_hint_name(name)
            || rt.privacy.should_skip_domain(name)
            || rt.tagger.is_system_domain(name)
            || rt.private_domains.iter().any(|d| in_zone(name, d))
            || rt
                .cfg
                .search_leaks
                .suffixes
                .iter()
                .any(|d| in_zone(name, &normalize(d)))
            || rt
                .cfg
                .zones
                .iter()
                .any(|z| z.enabled && in_zone(name, &normalize(&z.name)))
            || rt.forwarders.iter().any(|f| f.matches(name, ty))
            || self.inner.rewrites.lookup(name).is_some()
            || self
                .inner
                .temp
                .list()
                .iter()
                .any(|r| in_zone(name, &r.domain))
        {
            return None;
        }
        if rt.cfg.blocking.enabled {
            let blocker = self.inner.blocker.snapshot();
            if is_forced_nxdomain_canary(rt, name)
                || rt.cfg.blocking.groups.iter().any(|g| {
                    !matches!(
                        blocker
                            .evaluate_stage5(None, Some(&g.name), name, ty, false)
                            .outcome,
                        Stage5Outcome::Allowed {
                            safesearch: None,
                            ..
                        } | Stage5Outcome::Pass {
                            safesearch: None,
                            audit: None
                        } | Stage5Outcome::NotApplicable
                    )
                })
            {
                return None;
            }
        }
        Some(Query::query(to_fqdn(name).ok()?, ty))
    }

    /// Only called by the peer-token gate on an explicit warm-list request.
    pub fn popularity_hints(&self) -> Vec<WarmHint> {
        let rt = self.rt();
        if !self.sharing(&rt) || vrrp().as_deref() != Some("MASTER") {
            return vec![];
        }
        let min = rt.cfg.cache.predictive.min_count.max(2);
        rt.predictor
            .candidates(warren_dns_data::cache::predict::now(), min, MAX_HINTS * 4)
            .into_iter()
            .filter_map(|(_, ctx, _)| {
                if ctx.local
                    || !ctx.route.is_empty()
                    || ctx.dnssec
                    || ctx.q.query_class != DNSClass::IN
                {
                    return None;
                }
                let qtype = match ctx.q.query_type {
                    RecordType::A => AddressType::A,
                    RecordType::AAAA => AddressType::Aaaa,
                    _ => return None,
                };
                let hint = WarmHint {
                    name: normalize(&ctx.q.name.to_ascii()),
                    qtype,
                };
                self.hint_query(&rt, &hint)?;
                Some(hint)
            })
            .take(MAX_HINTS)
            .collect()
    }

    pub fn wants_popularity(&self) -> bool {
        let rt = self.rt();
        self.sharing(&rt)
            && !rt.tier.outage()
            && rt.cfg.cache.predictive.max_qps > 0
            && vrrp().as_deref() == Some("BACKUP")
    }

    /// At most one cold fill per exchange. Never feed these back into learning.
    pub fn warm_from_peer(&self, hints: &[WarmHint]) {
        let rt = self.rt();
        if hints.is_empty() || hints.len() > MAX_HINTS || !self.wants_popularity() {
            return;
        }
        let best = hints
            .iter()
            .enumerate()
            .filter_map(|(i, hint)| {
                let q = self.hint_query(&rt, hint)?;
                let key = warren_dns_data::cache::key(&hint.name, q.query_type);
                if rt.cache.ttl_left(&key).is_some_and(|left| left > 0) {
                    return None;
                }
                let score = rt.cache.predictions.score(&key, (MAX_HINTS - i) as u16);
                (score > 0).then_some((score, key, q))
            })
            .max_by_key(|row| row.0);
        if let Some((_, key, q)) = best
            && self.inner.standby_limit.try_take()
        {
            self.spawn_prediction(
                &rt,
                key,
                PredictCtx {
                    route: String::new(),
                    servers: rt.upstreams.clone(),
                    q,
                    dnssec: false,
                    local: false,
                },
                true,
            );
        }
    }
}
