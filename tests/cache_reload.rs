//! Cache policy reloads through the running server, with a counted localhost upstream.
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use tokio::net::UdpSocket;
use warren::{cache::Freshness, config::Config, server::Server};

struct Harness {
    server: Arc<Server>,
    config: Config,
    dir: std::path::PathBuf,
    upstream_hits: Arc<AtomicUsize>,
    upstream: tokio::task::JoinHandle<()>,
    held: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Semaphore>,
}

impl Harness {
    async fn start() -> Self {
        Self::start_with_cache(warren::config::CacheConfig {
            prefetch_secs: 0,
            persist: false,
            min_ttl: 0,
            ..Default::default()
        })
        .await
    }

    async fn start_with_cache(cache: warren::config::CacheConfig) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits = upstream_hits.clone();
        let held = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let (upstream_held, upstream_release) = (held.clone(), release.clone());
        let upstream = tokio::spawn(async move {
            let mut buf = [0; 4096];
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let index = hits.fetch_add(1, Ordering::SeqCst);
                let request = Message::from_vec(&buf[..n]).unwrap();
                let q = request.queries[0].clone();
                let mut response = Message::response(request.metadata.id, OpCode::Query);
                response.add_query(q.clone());
                let name = q.name.to_ascii();
                if name == "held.test." && index == 0 {
                    upstream_held.notify_one();
                    upstream_release.acquire().await.unwrap().forget();
                }
                if !name.starts_with("negative.") {
                    let ttl = if name.starts_with("zero.") { 0 } else { 120 };
                    response.add_answer(Record::from_rdata(
                        q.name,
                        ttl,
                        RData::A(A("93.184.216.34".parse().unwrap())),
                    ));
                }
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "warren-cache-reload-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = Config::default();
        config.server.listen = vec!["127.0.0.1:0".parse::<SocketAddr>().unwrap()];
        config.server.http_listen = Some("127.0.0.1:0".parse().unwrap());
        config.server.control_socket = dir.join("control.sock");
        config.server.state_dir = dir.clone();
        config.upstream.servers = vec![format!("udp://{addr}")];
        config.upstream.dnssec_check.enabled = false;
        config.cache = cache;
        let path = dir.join("config.jsonc");
        std::fs::write(&path, warren::config::to_jsonc(&config, &[]).unwrap()).unwrap();
        let server = warren::server::start(Config::load(&path).unwrap(), Some(path))
            .await
            .unwrap();
        Self {
            server,
            config,
            dir,
            upstream_hits,
            upstream,
            held,
            release,
        }
    }

    async fn reload(&self) {
        std::fs::write(
            self.dir.join("config.jsonc"),
            warren::config::to_jsonc(&self.config, &[]).unwrap(),
        )
        .unwrap();
        self.server.reload().await.unwrap();
    }

    async fn query(&self, name: &str) -> Message {
        query(self.server.dns_addrs[0], name).await
    }

    fn hits(&self) -> usize {
        self.upstream_hits.load(Ordering::SeqCst)
    }

    async fn stop(self) {
        self.server.shutdown().await;
        self.upstream.abort();
        std::fs::remove_dir_all(self.dir).unwrap();
    }
}

async fn query(addr: SocketAddr, name: &str) -> Message {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut request = Message::query();
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    socket
        .send_to(&request.to_vec().unwrap(), addr)
        .await
        .unwrap();
    let mut buf = [0; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    Message::from_vec(&buf[..n]).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// Authoring contract: reload must affect the cache used by real DNS, not just runtime
// config. Baseline leaves Cache::cfg frozen. Existing e2e reload tests only change rewrites.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_enable_capacity_and_ttl_policy() {
    let mut h = Harness::start().await;
    h.query("cached.test.").await;
    h.query("cached.test.").await;
    assert_eq!(h.hits(), 1);
    h.reload().await;
    h.query("cached.test.").await;
    assert_eq!(h.hits(), 1, "unchanged reload must preserve warm entries");

    h.config.cache.enabled = false;
    h.reload().await;
    h.query("cached.test.").await;
    h.query("cached.test.").await;
    assert_eq!(h.hits(), 3, "disabled cache must neither read nor insert");
    assert_eq!(h.server.resolver.cache().stats().entries, 0);
    assert!(!h.server.resolver.cache().inspect("", None, None, 1).enabled);
    h.config.cache.enabled = true;
    h.reload().await;
    h.query("cached.test.").await;
    h.query("cached.test.").await;
    assert_eq!(h.hits(), 4, "reenabling must populate the current cache");

    h.config.cache.max_entries = 1;
    h.reload().await;
    for i in 0..16 {
        h.query(&format!("small{i}.test.")).await;
    }
    assert!(
        h.server.resolver.cache().stats().entries <= 1,
        "reloaded capacity must bound retention"
    );
    h.config.cache.max_entries = 64;
    h.reload().await;
    h.query("large1.test.").await;
    h.query("large2.test.").await;
    let hits = h.hits();
    h.query("large1.test.").await;
    h.query("large2.test.").await;
    assert_eq!(
        h.hits(),
        hits,
        "growing capacity must retain multiple entries"
    );

    h.config.cache.max_ttl = 30;
    h.config.cache.serve_stale_secs = 0;
    h.reload().await;
    assert_eq!(
        h.server.resolver.cache().stats().entries,
        0,
        "changed policy invalidates entries"
    );
    h.query("ttl.test.").await;
    assert!(h.query("ttl.test.").await.answers[0].ttl <= 30);
    assert!(
        h.server
            .resolver
            .cache()
            .get_at("ttl.test|A", now() + 60)
            .is_none(),
        "new max TTL must expire entries"
    );

    h.config.cache.min_ttl = 30;
    h.config.cache.max_ttl = 60;
    h.reload().await;
    h.query("zero.test.").await;
    let hits = h.hits();
    h.query("zero.test.").await;
    assert_eq!(
        h.hits(),
        hits,
        "minimum TTL must retain zero-TTL upstream answers"
    );
    assert!(
        h.server
            .resolver
            .cache()
            .get_at("zero.test|A", now() + 20)
            .is_some()
    );

    h.config.cache.min_ttl = 0;
    h.config.cache.max_ttl = 1;
    h.config.cache.serve_stale_secs = 20;
    h.config.cache.stale_answer_ttl = 7;
    h.reload().await;
    h.query("stale.test.").await;
    let hit = h
        .server
        .resolver
        .cache()
        .get_at("stale.test|A", now() + 5)
        .unwrap();
    assert_eq!(hit.freshness, Freshness::Stale);
    assert_eq!(hit.remaining, 7);
    assert_eq!(
        Message::from_vec(&hit.to_wire(1, false)).unwrap().answers[0].ttl,
        7
    );
    h.config.cache.serve_stale_secs = 0;
    h.reload().await;
    let hits = h.hits();
    h.query("stale.test.").await;
    assert_eq!(
        h.hits(),
        hits + 1,
        "policy change cannot reuse the old stale generation"
    );
    assert!(
        h.server
            .resolver
            .cache()
            .get_at("stale.test|A", now() + 5)
            .is_none()
    );

    h.config.cache.max_ttl = 60;
    h.config.cache.negative_ttl = 20;
    h.config.cache.prefetch_secs = 15;
    h.reload().await;
    h.query("negative.test.").await;
    let hit = h
        .server
        .resolver
        .cache()
        .get_at("negative.test|A", now() + 10)
        .unwrap();
    assert_eq!(hit.freshness, Freshness::Prefetch);
    assert!(
        h.server
            .resolver
            .cache()
            .get_at("negative.test|A", now() + 30)
            .is_none()
    );
    h.stop().await;
}

// Distinct lifecycle contract: an upstream fetch started before reload must not refill
// the replacement cache. The barrier is in the fake upstream, not a production seam.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_isolates_inflight_writes_and_persists_current_generation() {
    let mut h = Harness::start().await;
    let old = h.server.resolver.cache();
    let addr = h.server.dns_addrs[0];
    let pending = tokio::spawn(async move { query(addr, "held.test.").await });
    tokio::time::timeout(Duration::from_secs(3), h.held.notified())
        .await
        .unwrap();

    h.config.cache.max_ttl = 30;
    h.reload().await;
    h.release.add_permits(1);
    assert_eq!(pending.await.unwrap().answers.len(), 1);
    assert_eq!(
        old.stats().entries,
        1,
        "old request may complete in its pinned generation"
    );
    assert_eq!(
        h.server.resolver.cache().stats().entries,
        0,
        "old in-flight insert must not escape into current cache"
    );
    assert_eq!(
        h.server.save_cache().unwrap(),
        0,
        "persistence must use current generation"
    );

    h.query("held.test.").await;
    h.query("held.test.").await;
    assert_eq!(
        h.hits(),
        2,
        "replacement cache must fetch then retain its own answer"
    );
    assert_eq!(h.server.save_cache().unwrap(), 1);
    let restored = warren::cache::Cache::new(&h.config.cache);
    assert_eq!(
        restored
            .load_with_policy(
                &h.dir.join("cache.bin"),
                h.server.resolver.cache_policy_hash(),
            )
            .unwrap(),
        1
    );
    assert!(restored.get("held.test|A").unwrap().remaining <= 30);
    h.stop().await;
}

async fn wait_for_periodic_cache(h: &Harness, name: &str) {
    h.query(name).await;
    let path = h.dir.join("cache.bin");
    tokio::time::timeout(Duration::from_secs(15), async {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("reloaded persistence schedule must save without waiting for its old 300s interval");
    let restored = warren::cache::Cache::new(&h.config.cache);
    restored
        .load_with_policy(&path, h.server.resolver.cache_policy_hash())
        .unwrap();
    assert!(
        restored
            .get(&format!("{}|A", name.trim_end_matches('.')))
            .is_some()
    );
}

async fn persistence_flag_cycle(toggle_enabled: bool) {
    let mut h = Harness::start_with_cache(warren::config::CacheConfig {
        enabled: !toggle_enabled,
        persist: toggle_enabled,
        persist_interval_secs: 300,
        prefetch_secs: 0,
        min_ttl: 0,
        ..Default::default()
    })
    .await;
    h.config.cache.enabled = true;
    h.config.cache.persist = true;
    h.config.cache.persist_interval_secs = 10;
    h.reload().await;
    wait_for_periodic_cache(&h, "periodic.test.").await;

    if toggle_enabled {
        h.config.cache.enabled = false;
    } else {
        h.config.cache.persist = false;
    }
    h.reload().await;
    let path = h.dir.join("cache.bin");
    std::fs::remove_file(&path).unwrap();
    // Observe a complete minimum production interval. No private clock, test-only
    // interval override or persistence entry point substitutes for the real timer.
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(
        !path.exists(),
        "periodic writes must stop when enabled or persist is false"
    );

    h.config.cache.enabled = true;
    h.config.cache.persist = true;
    h.reload().await;
    wait_for_periodic_cache(&h, "resumed.test.").await;
    h.stop().await;
}

// The existing persistence test only exercises explicit save/shutdown, not the
// background task's lifecycle. Both startup gates and each live flag are independent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_reconfigures_periodic_persistence_lifecycle() {
    tokio::join!(persistence_flag_cycle(true), persistence_flag_cycle(false));
}
