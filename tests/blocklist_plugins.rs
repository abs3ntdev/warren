//! `blocklist-source` plugins: the plugin list becomes a named blocklist groups reference,
//! survives restarts via the disk cache, keeps the last list when a fetch fails, and is
//! withdrawn when the plugin is removed. Uses the `blocklist-http` reference plugin against a
//! local HTTP list server, and the TinyGo example when `WARREN_TEST_GO_PLUGIN` is set.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use warren::config::Config;
use warren::server::Server;

mod common;
use common::wasm::build_plugin;
use common::*;

fn write_cfg(d: &Path, body: &Value) -> PathBuf {
    let p = d.join("config.json");
    std::fs::write(&p, serde_json::to_string_pretty(body).unwrap()).unwrap();
    p
}

fn cfg(d: &Path, upstream: SocketAddr, plugins: Value, lists: Value) -> Value {
    json!({
        "server": { "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0",
                    "control_socket": d.join("control.sock"), "state_dir": d },
        "upstream": { "servers": [format!("udp://{upstream}")], "timeout_ms": 500 },
        "cache": { "enabled": false },
        "rebinding": { "enabled": false },
        "blocking": {
            "groups": [ { "name": "lan", "clients": ["127.0.0.0/8"], "lists": lists } ]
        },
        "plugins": plugins,
    })
}

/// Serves a hosts-format list at /list.txt; `fail` switches to HTTP 500.
async fn list_server(fail: Arc<AtomicBool>) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let fail = fail.clone();
            tokio::spawn(async move {
                let req = read_request(&mut s).await;
                let resp = if fail.load(Ordering::SeqCst) {
                    http_resp("500 Internal Server Error", "")
                } else if req.starts_with("GET /list.txt") {
                    http_resp(
                        "200 OK",
                        "# test list\n0.0.0.0 ads.test\n0.0.0.0 tracker.test\n||adblock.test^\n",
                    )
                } else {
                    http_resp("404 Not Found", "")
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

fn plugin(list_addr: SocketAddr, interval: u64) -> Value {
    json!({
        "name": "remote",
        "path": build_plugin("blocklist-http"),
        "capabilities": { "allow_http": [list_addr.to_string()] },
        "hooks": { "blocklist": { "interval_secs": interval, "list_name": "remote-ads" } },
        "config": { "urls": [format!("http://{list_addr}/list.txt")], "block": ["static-block.test"] },
    })
}

async fn start(path: &Path) -> Arc<Server> {
    warren::server::start(Config::load(path).unwrap(), Some(path.to_path_buf()))
        .await
        .unwrap()
}

async fn nx(dns: SocketAddr, name: &str) -> bool {
    query_rcode(dns, name).await.unwrap().0 == "Non-Existent Domain"
}

/// Poll an async condition every 50 ms until it holds, panicking after 30 s.
async fn poll_until<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while !f().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {what}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn plugin_list_blocks_for_groups_caches_and_keeps_last_on_failure() {
    let d = tmpdir("bl-plugin");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let fail = Arc::new(AtomicBool::new(false));
    let lists = list_server(fail.clone()).await;
    let path = write_cfg(
        &d,
        &cfg(&d, up, json!([plugin(lists, 1)]), json!(["remote-ads"])),
    );
    let server = start(&path).await;
    let dns = server.dns_addrs[0];

    // First fetch: raw hosts/adblock text + static entry, referenced by group "lan".
    poll_until("first list fetch blocks ads.test", || nx(dns, "ads.test")).await;
    for n in [
        "ads.test",
        "sub.tracker.test",
        "adblock.test",
        "static-block.test",
    ] {
        assert!(nx(dns, n).await, "{n} should be blocked");
    }
    assert_eq!(query_rcode(dns, "fine.test").await.unwrap().0, "No Error");
    let e = server
        .resolver
        .explain(
            "ads.test",
            hickory_proto::rr::RecordType::A,
            "127.0.0.1".parse().unwrap(),
        )
        .await
        .unwrap();
    assert!(
        serde_json::to_string(&e)
            .unwrap()
            .contains("list:remote-ads"),
        "{e:?}"
    );
    let st = server.providers.get("blocklist:remote-ads").unwrap();
    assert_eq!((st.state.as_str(), st.rules), ("ok", 4), "{st:?}");

    // Fetch failure keeps the last list (state stale).
    fail.store(true, Ordering::SeqCst);
    let st2 = server.providers.clone();
    wait_for(|| {
        st2.get("blocklist:remote-ads")
            .is_some_and(|s| s.state == "stale")
    })
    .await;
    assert!(nx(dns, "ads.test").await, "last good list kept");
    server.shutdown().await;

    // Restart with the list server down: the disk cache serves the list immediately.
    let server = start(&path).await;
    let dns = server.dns_addrs[0];
    poll_until("cached list served at startup", || nx(dns, "tracker.test")).await;
    let st4 = server.providers.clone();
    wait_for(|| {
        st4.get("blocklist:remote-ads")
            .is_some_and(|s| s.cached_at_unix.is_some())
    })
    .await;

    // Removing the plugin withdraws the list (group references it no more either).
    std::fs::write(
        &path,
        serde_json::to_string(&cfg(&d, up, json!([]), json!([]))).unwrap(),
    )
    .unwrap();
    server.reload_with_reason("test").await.unwrap();
    // Withdrawal may complete asynchronously after reload returns: poll instead of asserting once.
    poll_until("ads.test unblocked after plugin removal", || async {
        !nx(dns, "ads.test").await
    })
    .await;
    let st5 = server.providers.clone();
    wait_for(|| st5.get("blocklist:remote-ads").is_none()).await;
    server.shutdown().await;

    // Failed first load still publishes the cache. Keep the group referencing the list
    // while removing the plugin so an empty group cannot mask a stale publication.
    let mut broken = plugin(lists, 1);
    broken["path"] = json!(d.join("missing.wasm"));
    write_cfg(&d, &cfg(&d, up, json!([broken]), json!(["remote-ads"])));
    let server = start(&path).await;
    assert!(server.plugins.info().await[0].load_error.is_some());
    let dns = server.dns_addrs[0];
    poll_until("cached list with missing guest", || nx(dns, "ads.test")).await;
    let cached = Config::load(&path).unwrap().plugins.remove(0);
    let mut previous = cached.clone();
    previous.name = "previous".into();
    server.plugins.apply(std::slice::from_ref(&previous)).await;
    previous.hooks.blocklist.as_mut().unwrap().list_name = None;
    server.plugins.apply(&[cached, previous]).await;
    assert_eq!(
        server.providers.get("blocklist:remote-ads").unwrap().state,
        "stale"
    );
    poll_until("reassigned list served from cache", || nx(dns, "ads.test")).await;
    server.plugins.apply(&[]).await;
    assert!(server.providers.get("blocklist:remote-ads").is_none());
    poll_until("cached list withdrawn", || async {
        !nx(dns, "ads.test").await
    })
    .await;
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn groups_may_reference_plugin_lists_only_when_a_plugin_provides_them() {
    let d = tmpdir("bl-validate");
    let up: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let ok = cfg(&d, up, json!([plugin(up, 60)]), json!(["remote-ads"]));
    Config::load(&write_cfg(&d, &ok)).unwrap();
    let bad = cfg(&d, up, json!([]), json!(["remote-ads"]));
    let e = Config::load(&write_cfg(&d, &bad)).unwrap_err();
    assert!(
        format!("{e:#}").contains("unknown list remote-ads"),
        "{e:#}"
    );
    let mut zero = plugin(up, 0);
    zero["hooks"]["blocklist"]["interval_secs"] = json!(0);
    assert!(Config::load(&write_cfg(&d, &cfg(&d, up, json!([zero]), json!([])))).is_err());
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test]
async fn verify_lists_blocklist_hook() {
    let v = warren::plugins::verify(&build_plugin("blocklist-http"), None, None)
        .await
        .unwrap();
    assert_eq!(v["exports"], json!(["blocklist.fetch"]));
}

/// TinyGo example publishes its zones + a raw hosts line as a list.
#[tokio::test(flavor = "multi_thread")]
async fn go_sdk_blocklist_source() {
    let Ok(go) = std::env::var("WARREN_TEST_GO_PLUGIN") else {
        eprintln!(
            "SKIPPED go_sdk_blocklist_source: set WARREN_TEST_GO_PLUGIN to a TinyGo-built sdk/go/examples/blocklist .wasm"
        );
        return;
    };
    let d = tmpdir("bl-go");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let p = json!({"name": "goblock", "path": go, "hooks": {"blocklist": {"interval_secs": 3600}}, "config": {"zones": ["gozone.test"]}});
    let path = write_cfg(&d, &cfg(&d, up, json!([p]), json!(["goblock"])));
    let server = start(&path).await;
    let dns = server.dns_addrs[0];
    let st = server.providers.clone();
    wait_for(|| st.get("blocklist:goblock").is_some_and(|s| s.state == "ok")).await;
    assert!(nx(dns, "go-raw.test").await, "raw hosts text from Go");
    assert_eq!(server.providers.get("blocklist:goblock").unwrap().rules, 2);
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}
