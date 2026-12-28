//! Compare the *effective* local answer space using two whole-store digests.
//! Optional cache hints are separate from rewrite data and never enter readiness.
use std::collections::BTreeSet;
use std::sync::Arc;

use futures::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use warren_config::{Config, ViewConfig};
use warren_dns_data::rewrite::{RewriteStore, RewriteTargetRef, ViewCtx};
use warren_observability::events::now_ms;
use warren_pipeline::WarmHint;

use super::Health;
use crate::{Server, cluster::PeerState, config_sync::peer_token};

#[derive(Serialize, Deserialize)]
pub struct PeerSnapshot {
    health: Health,
    rewrites: Option<Fingerprint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    warm: Vec<WarmHint>,
}

#[derive(Serialize, Deserialize)]
struct Fingerprint {
    answers: [u8; 32],
    with_ttl: [u8; 32],
    patterns: usize,
    wildcards: usize,
}

// A missing rule and a pass-through hole both mean no local answer. PTR
// placeholders are the exception. Never invoke the resolver or a DNS client.
fn answer(store: &RewriteStore, name: &str, view: Option<ViewCtx<'_>>) -> Option<([u8; 32], u32)> {
    store.lookup_view_with(name, view, |m| {
        let data = match m.target {
            RewriteTargetRef::Answer { ips, ttl } => {
                let mut ips = ips.to_vec();
                ips.sort_unstable();
                let mut rich = store.rich_for(m.provider, m.pattern);
                if let Some(r) = &mut rich {
                    r.ttl = 0;
                }
                (serde_json::to_vec(&(ips, rich)).ok()?, ttl)
            }
            RewriteTargetRef::Upstream => {
                let ptr = store.ptr_for(m.provider, m.pattern)?;
                (serde_json::to_vec(&ptr.name).ok()?, ptr.ttl)
            }
        };
        Some((Sha256::digest(data.0).into(), data.1))
    })?
}

fn fingerprint(store: &RewriteStore, views: &[ViewConfig]) -> Option<Fingerprint> {
    // The store only exposes bulk enumeration. Reject oversized indexes before
    // cloning, and cap the actual work across all split-horizon views.
    const MAX: usize = 16_384;
    let fits = |n: usize| n <= MAX / (views.len() + 1);
    if !fits(store.len() + store.suppressed_count()) {
        return None;
    }
    let patterns: BTreeSet<_> = store
        .all()
        .into_iter()
        .map(|(_, r)| r.pattern)
        .chain(store.all_ptr().into_iter().map(|(_, p)| p.pattern))
        .collect();
    if !fits(patterns.len()) {
        return None;
    }
    let mut answers = Sha256::new();
    let mut with_ttl = Sha256::new();
    for view in std::iter::once(None).chain(views.iter().map(|v| {
        Some(ViewCtx {
            name: &v.name,
            providers: (!v.providers.is_empty()).then_some(v.providers.as_slice()),
        })
    })) {
        for name in &patterns {
            // Looking up the literal '*.zone' hits the wildcard itself without
            // colliding with any exact host. Compare each boundary to what the
            // next broader wildcard would serve, so redundant exact names and
            // shadowed Docker rules do not create false mismatches.
            let actual = answer(store, name, view);
            let inherited = name
                .strip_prefix("*.")
                .unwrap_or(name)
                .split_once('.')
                .and_then(|(_, suffix)| answer(store, &format!("*.{suffix}"), view));
            if actual != inherited {
                let key =
                    serde_json::to_vec(&(view.map(|v| v.name), name, actual.map(|a| a.0))).ok()?;
                if actual.map(|a| a.0) != inherited.map(|a| a.0) {
                    answers.update(&key);
                }
                with_ttl.update(key);
                with_ttl.update(actual.map_or(0, |a| a.1).to_be_bytes());
            }
        }
    }
    Some(Fingerprint {
        answers: answers.finalize().into(),
        with_ttl: with_ttl.finalize().into(),
        patterns: patterns.len(),
        wildcards: patterns.iter().filter(|s| s.starts_with("*.")).count(),
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Disabled,
    #[default]
    Unknown,
    Match,
    TtlOnly,
    Mismatch,
}

#[derive(Serialize)]
pub(super) struct Peer {
    pub index: usize,
    pub reachable: bool,
    pub drift: Option<bool>,
    pub status: Status,
    pub health: Option<Health>,
}

#[derive(Default, Serialize)]
pub(super) struct Parity {
    #[serde(skip)]
    pub generation: u64,
    pub checked_at_ms: Option<u64>,
    pub status: Status,
    pub patterns: Option<usize>,
    pub wildcards: Option<usize>,
    pub peers: Vec<Peer>,
}

async fn fetch(
    client: &reqwest::Client,
    peer: &str,
    token: &str,
    warm: bool,
) -> Option<PeerSnapshot> {
    let query = if warm { "?warm=1" } else { "" };
    let url = format!(
        "{}/api/v1/cluster/parity{query}",
        peer.trim_end_matches('/')
    );
    let mut response = client.get(url).bearer_auth(token).send().await.ok()?;
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 4096 {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).ok()
}

impl Server {
    pub fn parity_snapshot(&self, cfg: &Config, warm: bool) -> PeerSnapshot {
        PeerSnapshot {
            health: Health::collect(
                self,
                cfg,
                false,
                self.resolver.retry_diagnostics()["outage"] == true,
            ),
            rewrites: fingerprint(self.resolver.rewrites(), &cfg.views),
            warm: if warm && cfg.cache.predictive.share_popularity {
                self.resolver.popularity_hints()
            } else {
                vec![]
            },
        }
    }

    pub(crate) async fn check_parity(
        &self,
        client: &reqwest::Client,
        cfg: &Config,
        generation: u64,
        states: Vec<(String, PeerState)>,
    ) {
        let token = peer_token(cfg, self.config_path.as_deref());
        let local = if token.is_some() {
            let store = self.resolver.rewrites().clone();
            let views = cfg.views.clone();
            tokio::task::spawn_blocking(move || fingerprint(&store, &views))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let ours = local.as_ref();
        let token = token.as_deref();
        let peers: Vec<_> = stream::iter(states.into_iter().enumerate())
            .map(|(index, (url, state))| async move {
                let warm = state == PeerState::InSync
                    && cfg.cache.predictive.share_popularity
                    && self.resolver.wants_popularity();
                let remote = match token {
                    Some(t) => fetch(client, &url, t, warm).await,
                    None => None,
                };
                let status = match (ours, remote.as_ref().and_then(|p| p.rewrites.as_ref())) {
                    _ if token.is_none() => Status::Disabled,
                    (Some(a), Some(b)) if a.answers != b.answers => Status::Mismatch,
                    (Some(a), Some(b)) if a.with_ttl != b.with_ttl => Status::TtlOnly,
                    (Some(_), Some(_)) => Status::Match,
                    _ => Status::Unknown,
                };
                let reachable = !matches!(state, PeerState::Unreachable { .. });
                if warm
                    && status == Status::Match
                    && self.reload_generation() == generation
                    && let Some(snapshot) = &remote
                {
                    self.resolver.warm_from_peer(&snapshot.warm);
                }
                Peer {
                    index,
                    reachable,
                    drift: reachable.then_some(state != PeerState::InSync),
                    status,
                    health: remote.map(|p| p.health),
                }
            })
            .buffered(4)
            .collect()
            .await;
        let status = [
            Status::Mismatch,
            Status::Unknown,
            Status::Disabled,
            Status::TtlOnly,
            Status::Match,
        ]
        .into_iter()
        .find(|&s| peers.iter().any(|p| p.status == s))
        .unwrap_or(Status::Disabled);
        self.readiness.parity.store(Arc::new(Parity {
            generation,
            checked_at_ms: Some(now_ms()),
            status,
            peers,
            patterns: ours.map(|f| f.patterns),
            wildcards: ours.map(|f| f.wildcards),
        }));
    }
}
