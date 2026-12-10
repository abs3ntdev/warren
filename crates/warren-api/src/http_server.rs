//! HTTP/1.1 listener for `/health`, `/metrics`, `/plugins/*`, `/api/v1/*`, and optional UI.
//!
//! Lives under `api` rather than `server` so `server` stays free of `api`/`ui` dependencies,
//! and accepts an optional [`UiHandler`] function-pointer pair so `api` stays free of `ui`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http_body_util::Full;
use hyper::body::Bytes;
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, watch};

use crate::AppState;
use warren_server::server::Server;

const MAX_HTTP_CONNS: usize = 512;
const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub type UiServeFn =
    fn(&http::Method, &str, Option<&str>, Option<&str>) -> hyper::Response<Full<Bytes>>;

/// Optional embedded web UI hooks passed in by the binary crate.
#[derive(Clone, Copy)]
pub struct UiHandler {
    pub reserved: fn(&str) -> bool,
    pub serve: UiServeFn,
}

/// `(status, content-type, body)`.
pub type HttpResponse = (http::StatusCode, &'static str, String);

/// Maps a request method, path, query, and optional `Authorization` header to a response.
pub type HttpHandler = Arc<
    dyn Fn(
            &http::Method,
            &str,
            Option<&str>,
            Option<&str>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = HttpResponse> + Send>>
        + Send
        + Sync,
>;

/// Serve `/health`, `/metrics`, `/plugins/*`, `/api/v1/*`, and (when provided) the embedded UI.
pub async fn serve_http(
    l: TcpListener,
    server: Arc<Server>,
    ui: Option<UiHandler>,
    stop: watch::Receiver<bool>,
) {
    let api = AppState::new(server.clone());
    let api_for_plugins = api.clone();
    let handler: HttpHandler = Arc::new(
        move |method: &http::Method, path: &str, query: Option<&str>, auth: Option<&str>| {
            if let Some(rest) = path.strip_prefix("/plugins/") {
                let (server, api, method, rest, query, auth) = (
                    server.clone(),
                    api_for_plugins.clone(),
                    method.clone(),
                    rest.to_string(),
                    query.map(String::from),
                    auth.map(String::from),
                );
                return Box::pin(async move {
                    plugin_route(
                        &server,
                        Some(&api),
                        &method,
                        &rest,
                        query.as_deref(),
                        auth.as_deref(),
                    )
                    .await
                });
            }
            let r = match path {
                "/health" => {
                    let cfg = server.resolver.config();
                    let degraded = upstreams_down(&cfg);
                    let mut v = serde_json::json!({
                        "status": if degraded.is_some() { "degraded" } else { "ok" },
                        "uptime_secs": server.started.elapsed().as_secs(),
                        "providers": server.providers.snapshot(),
                        "config_hash": warren_server::cluster::config_hash(&cfg),
                        "sync_hash": server.sync.hash(),
                        "version": env!("CARGO_PKG_VERSION"),
                        "build": warren_observability::build::local(),
                    });
                    let code = match degraded {
                        Some(reason) => {
                            v["reason"] = reason.into();
                            http::StatusCode::SERVICE_UNAVAILABLE
                        }
                        None => http::StatusCode::OK,
                    };
                    (code, "application/json", v.to_string())
                }
                "/metrics" => (
                    http::StatusCode::OK,
                    "text/plain; version=0.0.4",
                    server.render_metrics(),
                ),
                _ => (
                    http::StatusCode::NOT_FOUND,
                    "application/json",
                    "{\"error\":\"not found\"}".to_string(),
                ),
            };
            Box::pin(std::future::ready(r))
        },
    );
    serve_http_with(l, handler, Some(api), ui, stop).await
}

/// `/health` degraded reason: every configured upstream is down per `[health]`.
pub fn upstreams_down(cfg: &warren_config::Config) -> Option<String> {
    let labels: Vec<String> = cfg
        .upstream
        .servers
        .iter()
        .chain(&cfg.upstream.fallback_servers)
        .filter_map(|s| warren_upstream::Upstream::parse(s).ok())
        .map(|u| u.label())
        .collect();
    warren_upstream::score::board().all_down(
        &labels,
        cfg.health.upstream_failures,
        cfg.health.upstream_down_secs,
        std::time::Instant::now(),
    )
}

/// `GET /plugins/<name>/<method>?k=v&...` -> plugin `control.call(method, {"k": "v", ...})`.
/// Disabled (`404`) when management API auth is not configured; otherwise restricted to `GET`,
/// authenticated via `Authorization: Bearer <token>`, and limited to read-only methods
/// (`crate::read_allowed`).
pub async fn plugin_route(
    server: &Server,
    api: Option<&AppState>,
    http_method: &http::Method,
    rest: &str,
    query: Option<&str>,
    authorization: Option<&str>,
) -> HttpResponse {
    let json = "application/json";
    let err = |status, m: String| (status, json, serde_json::json!({ "error": m }).to_string());
    let Some(api) = api.filter(|a| a.enabled()) else {
        return err(
            http::StatusCode::NOT_FOUND,
            "management API disabled (no api.tokens, api.users or api.oidc configured)".into(),
        );
    };
    if *http_method != http::Method::GET {
        return err(
            http::StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed; use GET".into(),
        );
    }
    if api.auth().authenticate(authorization).is_none() {
        return err(
            http::StatusCode::UNAUTHORIZED,
            "missing or invalid bearer token".into(),
        );
    }
    let Some((name, method)) = rest
        .split_once('/')
        .filter(|(n, m)| !n.is_empty() && !m.is_empty() && !m.contains('/'))
    else {
        return err(
            http::StatusCode::NOT_FOUND,
            "use /plugins/<name>/<method>".into(),
        );
    };
    if !crate::read_allowed(&server.resolver.config().api, name, method) {
        return err(
            http::StatusCode::FORBIDDEN,
            format!("method {name}.{method} is not allowed on HTTP /plugins route"),
        );
    }
    let mut params = serde_json::Map::new();
    for kv in query.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        params.insert(pct_decode(k), serde_json::Value::String(pct_decode(v)));
    }
    let params = if params.is_empty() {
        "null".to_string()
    } else {
        serde_json::Value::Object(params).to_string()
    };
    match server.plugins.call(name, method, &params).await {
        Ok(body) => (http::StatusCode::OK, json, body),
        Err(e) if e.to_string().contains("not running") => {
            err(http::StatusCode::NOT_FOUND, format!("{e:#}"))
        }
        Err(e) => err(http::StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                Some(v) => {
                    out.push(v);
                    i += 2;
                }
                None => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// HTTP/1.1 server (hyper) for the health/metrics/API/UI endpoints with keep-alive and bounded concurrency.
pub async fn serve_http_with(
    l: TcpListener,
    handler: HttpHandler,
    api: Option<Arc<AppState>>,
    ui: Option<UiHandler>,
    mut stop: watch::Receiver<bool>,
) {
    use hyper_util::rt::{TokioIo, TokioTimer};

    struct FlightGuard {
        in_flight: Arc<AtomicUsize>,
        activity: Arc<Notify>,
    }
    impl Drop for FlightGuard {
        fn drop(&mut self) {
            self.in_flight.fetch_sub(1, Ordering::Release);
            self.activity.notify_one();
        }
    }

    let sem = Arc::new(Semaphore::new(MAX_HTTP_CONNS));
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((s, peer)) = r else { continue };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(s);
                    continue;
                };
                let handler = handler.clone();
                let api = api.clone();
                let mut conn_stop = stop.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let in_flight = Arc::new(AtomicUsize::new(0));
                    let activity = Arc::new(Notify::new());
                    let svc_in_flight = in_flight.clone();
                    let svc_activity = activity.clone();
                    let svc_stop = conn_stop.clone();
                    let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        svc_in_flight.fetch_add(1, Ordering::Acquire);
                        svc_activity.notify_one();
                        let guard = FlightGuard {
                            in_flight: svc_in_flight.clone(),
                            activity: svc_activity.clone(),
                        };
                        let path = req.uri().path();
                        let is_sse = api.is_some() && crate::http::is_events_path(path);
                        // Web UI: any non-reserved path when UI handler + API state are present and `api.ui` is on.
                        let serve_ui = ui.filter(|u| {
                            api.as_ref()
                                .is_some_and(|a| !(u.reserved)(path) && a.ui_enabled())
                        });
                        let api = api.clone().filter(|_| path.starts_with(crate::PREFIX));
                        let sse_stop = svc_stop.clone();
                        let auth_hdr = req
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok());
                        let fixed = (api.is_none() && serve_ui.is_none())
                            .then(|| handler(req.method(), path, req.uri().query(), auth_hdr));
                        async move {
                            if is_sse
                                && let Some(api) = api
                            {
                                // Move `guard` into the SSE body so `in_flight` stays > 0 and
                                // HTTP_IDLE_TIMEOUT does not close long-lived SSE streams.
                                return Ok::<hyper::Response<crate::http::HttpBody>, std::convert::Infallible>(
                                    crate::http::serve_events(&api, req, sse_stop, guard),
                                );
                            }
                            let _guard = guard;
                            if let Some(u) = serve_ui {
                                let inm = req
                                    .headers()
                                    .get(http::header::IF_NONE_MATCH)
                                    .and_then(|v| v.to_str().ok());
                                let ae = req
                                    .headers()
                                    .get(http::header::ACCEPT_ENCODING)
                                    .and_then(|v| v.to_str().ok());
                                return Ok::<_, std::convert::Infallible>(
                                    (u.serve)(req.method(), req.uri().path(), inm, ae)
                                        .map(http_body_util::Either::Left),
                                );
                            }
                            if let Some(api) = api {
                                return Ok::<_, std::convert::Infallible>(
                                    crate::http::serve(&api, req, Some(peer.ip()))
                                        .await
                                        .map(http_body_util::Either::Left),
                                );
                            }
                            let (status, ctype, body) = fixed.expect("set when not api").await;
                            let mut b = hyper::Response::builder()
                                .status(status)
                                .header(http::header::CONTENT_TYPE, ctype)
                                .header("x-content-type-options", "nosniff");
                            if status == http::StatusCode::METHOD_NOT_ALLOWED {
                                b = b.header(http::header::ALLOW, "GET");
                            }
                            Ok(b.body(http_body_util::Either::Left(Full::new(Bytes::from(body))))
                                .expect("valid response"))
                        }
                    });
                    let conn = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(5))
                        .title_case_headers(true)
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(s), svc);
                    tokio::pin!(conn);
                    let idle = tokio::time::sleep(HTTP_IDLE_TIMEOUT);
                    tokio::pin!(idle);
                    loop {
                        tokio::select! {
                            _ = &mut conn => return,
                            _ = conn_stop.changed() => {
                                conn.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(Duration::from_secs(2), &mut conn).await;
                                return;
                            }
                            _ = activity.notified() => {
                                idle.as_mut().reset(tokio::time::Instant::now() + HTTP_IDLE_TIMEOUT);
                            }
                            _ = &mut idle => {
                                if in_flight.load(Ordering::Acquire) == 0 {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_secs(2), &mut conn).await;
                                    return;
                                }
                                idle.as_mut().reset(tokio::time::Instant::now() + HTTP_IDLE_TIMEOUT);
                            }
                        }
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    use super::*;
    use warren_config::Config;

    async fn start() -> (SocketAddr, watch::Sender<bool>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let handler: HttpHandler = Arc::new(
            |_m: &http::Method, p: &str, _q: Option<&str>, _a: Option<&str>| {
                Box::pin(std::future::ready(match p {
                    "/health" => (
                        http::StatusCode::OK,
                        "application/json",
                        "{\"status\":\"ok\"}".into(),
                    ),
                    _ => (
                        http::StatusCode::NOT_FOUND,
                        "application/json",
                        "{\"error\":\"not found\"}".into(),
                    ),
                }))
            },
        );
        tokio::spawn(serve_http_with(l, handler, None, None, rx));
        (addr, tx)
    }

    async fn roundtrip(addr: SocketAddr, parts: &[&str]) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        for p in parts {
            s.write_all(p.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    fn make_dns_query(id: u16, name: &str) -> Vec<u8> {
        use hickory_proto::op::{Message, MessageType, OpCode, Query};
        use hickory_proto::rr::{Name, RecordType};
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        msg.to_vec().unwrap()
    }

    #[tokio::test]
    async fn request_in_partial_writes() {
        let (addr, _tx) = start().await;
        let out = roundtrip(
            addr,
            &[
                "GE",
                "T /hea",
                "lth?x=1 HTTP/1.1\r\nHo",
                "st: a\r\nConnection: close\r\n",
                "\r\n",
            ],
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
        assert!(
            out.to_ascii_lowercase()
                .contains("content-type: application/json"),
            "{out}"
        );
        assert!(out.ends_with("{\"status\":\"ok\"}"), "{out}");
    }

    #[test]
    fn health_degraded_when_all_upstreams_down() {
        let mut cfg = warren_config::Config::default();
        cfg.upstream.servers = vec!["udp://192.0.2.71:53".into(), "udp://192.0.2.72:53".into()];
        cfg.health = warren_config::HealthConfig {
            upstream_failures: 2,
            upstream_down_secs: 0,
        };
        let ucfg = warren_config::UpstreamConfig {
            eject_after: 0,
            ..Default::default()
        };
        let labels: Vec<String> = cfg
            .upstream
            .servers
            .iter()
            .map(|s| warren_upstream::Upstream::parse(s).unwrap().label())
            .collect();
        let b = warren_upstream::score::board();
        assert_eq!(upstreams_down(&cfg), None);
        for l in &labels {
            b.record_err(l, true, &ucfg);
            b.record_err(l, true, &ucfg);
        }
        assert!(upstreams_down(&cfg).is_some_and(|r| r.contains("all 2 upstreams")));
        b.record_ok(&labels[0], Duration::from_millis(3));
        assert_eq!(upstreams_down(&cfg), None);
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(pct_decode("192.168.1.5"), "192.168.1.5");
        assert_eq!(pct_decode("a%2Fb+c%"), "a/b c%");
        assert_eq!(pct_decode("%zz%41"), "%zzA");
    }

    #[tokio::test]
    async fn not_found() {
        let (addr, _tx) = start().await;
        let out = roundtrip(
            addr,
            &["GET /nope HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"],
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 404 Not Found\r\n"), "{out}");
        assert!(
            out.to_ascii_lowercase()
                .contains("x-content-type-options: nosniff"),
            "{out}"
        );
        assert!(out.ends_with("{\"error\":\"not found\"}"), "{out}");
    }

    #[tokio::test]
    async fn http_keep_alive_reuses_connection() {
        let (addr, _tx) = start().await;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /health HTTP/1.1\r\nHost: a\r\n\r\nGET /health HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert_eq!(out.matches("HTTP/1.1 200 OK").count(), 2, "{out}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn plugin_route_enforces_method_auth_and_read_allowlist() {
        let d = std::env::temp_dir().join(format!(
            "warren-srv-plugroute-{}-{}",
            std::process::id(),
            crate::auth::random_hex(4)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("tok"), "secret-tok-1\n").unwrap();
        let cfg_path = d.join("warren.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }},
  "api": {{
    "tokens": [{{ "name": "reader", "secret": {{ "file": "tok" }} }}]
  }}
}}"#,
                d = d.display()
            ),
        )
        .unwrap();
        let server = crate::start_server(
            Config::load(&cfg_path).unwrap(),
            Some(cfg_path.clone()),
            None,
        )
        .await
        .unwrap();
        let api = crate::AppState::new(server.clone());

        // Non-GET rejected with 405.
        let (st, _, _) = plugin_route(
            &server,
            Some(&api),
            &http::Method::POST,
            "devices/list",
            None,
            Some("Bearer secret-tok-1"),
        )
        .await;
        assert_eq!(st, http::StatusCode::METHOD_NOT_ALLOWED);

        // Missing or bad token rejected with 401 when API auth is enabled.
        let (st, _, _) = plugin_route(
            &server,
            Some(&api),
            &http::Method::GET,
            "devices/list",
            None,
            None,
        )
        .await;
        assert_eq!(st, http::StatusCode::UNAUTHORIZED);
        let (st, _, _) = plugin_route(
            &server,
            Some(&api),
            &http::Method::GET,
            "devices/list",
            None,
            Some("Bearer wrong"),
        )
        .await;
        assert_eq!(st, http::StatusCode::UNAUTHORIZED);

        // Mutating / non-allowlisted methods rejected with 403 even with a valid token.
        for path in [
            "devices/forget",
            "devices/label",
            "config-history/show",
            "config-history/rollback",
        ] {
            let (st, _, _) = plugin_route(
                &server,
                Some(&api),
                &http::Method::GET,
                path,
                None,
                Some("Bearer secret-tok-1"),
            )
            .await;
            assert_eq!(st, http::StatusCode::FORBIDDEN, "{path}");
        }

        // Allowlisted read method passes gate and reaches plugin dispatch (404 not running).
        let (st, _, body) = plugin_route(
            &server,
            Some(&api),
            &http::Method::GET,
            "insights/summary",
            Some("since=1h"),
            Some("Bearer secret-tok-1"),
        )
        .await;
        assert_eq!(st, http::StatusCode::NOT_FOUND);
        assert!(body.contains("not running"), "{body}");

        // Secret rotation on disk takes effect immediately after `server.reload()` even though
        // `ApiConfig` itself is unchanged.
        std::fs::write(d.join("tok"), "secret-tok-2\n").unwrap();
        server.reload().await.unwrap();
        assert!(
            api.auth()
                .authenticate(Some("Bearer secret-tok-1"))
                .is_none()
        );
        assert!(
            api.auth()
                .authenticate(Some("Bearer secret-tok-2"))
                .is_some()
        );

        // Without API state / auth configured, `/plugins/*` is disabled (404).
        let (st, _, body) = plugin_route(
            &server,
            None,
            &http::Method::GET,
            "insights/summary",
            None,
            None,
        )
        .await;
        assert_eq!(st, http::StatusCode::NOT_FOUND);
        assert!(body.contains("disabled"), "{body}");
        let (st, _, body) = plugin_route(
            &server,
            None,
            &http::Method::POST,
            "insights/top",
            None,
            None,
        )
        .await;
        assert_eq!(st, http::StatusCode::NOT_FOUND);
        assert!(body.contains("disabled"), "{body}");

        // Real HTTP server with no API auth configured returns 404 for `/plugins/*`.
        let d_noauth = std::env::temp_dir().join(format!(
            "warren-srv-plugroute-noauth-{}-{}",
            std::process::id(),
            crate::auth::random_hex(4)
        ));
        let _ = std::fs::remove_dir_all(&d_noauth);
        std::fs::create_dir_all(&d_noauth).unwrap();
        let noauth_cfg = d_noauth.join("warren.jsonc");
        std::fs::write(
            &noauth_cfg,
            format!(
                r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200 }},
  "cache": {{ "enabled": false }}
}}"#,
                d = d_noauth.display()
            ),
        )
        .unwrap();
        let noauth_server =
            crate::start_server(Config::load(&noauth_cfg).unwrap(), Some(noauth_cfg), None)
                .await
                .unwrap();
        let noauth_api = crate::AppState::new(noauth_server.clone());
        assert!(!noauth_api.enabled());
        let (st, _, body) = plugin_route(
            &noauth_server,
            Some(&noauth_api),
            &http::Method::GET,
            "pg-querylog/search",
            None,
            None,
        )
        .await;
        assert_eq!(st, http::StatusCode::NOT_FOUND);
        assert!(body.contains("disabled"), "{body}");
        let raw_resp = roundtrip(
            noauth_server.http_addr.unwrap(),
            &["GET /plugins/pg-querylog/search HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"],
        )
        .await;
        assert!(raw_resp.starts_with("HTTP/1.1 404 "), "{raw_resp}");
        noauth_server.shutdown().await;
        let _ = std::fs::remove_dir_all(&d_noauth);

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sse_events_require_auth_and_stream_filtered_queries() {
        let d = std::env::temp_dir().join(format!(
            "warren-sse-test-{}-{}",
            std::process::id(),
            crate::auth::random_hex(4)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("tok"), "sse-secret-tok\n").unwrap();
        let cfg_path = d.join("warren.jsonc");
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{
  "server": {{ "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0", "control_socket": "{d}/c.sock", "state_dir": "{d}" }},
  "upstream": {{ "servers": ["udp://127.0.0.1:9"], "timeout_ms": 200, "dnssec_check": {{ "enabled": false }} }},
  "cache": {{ "enabled": false }},
  "querylog": {{ "enabled": false }},
  "rewrites": [{{ "name": "allowed.test", "answer": ["192.0.2.9"] }}],
  "blocking": {{
    "groups": [{{ "name": "lan", "clients": ["127.0.0.1/32"], "block": ["blocked.test"] }}]
  }},
  "api": {{
    "tokens": [{{ "name": "reader", "secret": {{ "file": "tok" }} }}]
  }}
}}"#,
                d = d.display()
            ),
        )
        .unwrap();

        let server = crate::start_server(Config::load(&cfg_path).unwrap(), Some(cfg_path), None)
            .await
            .unwrap();
        let http_addr = server.http_addr.unwrap();
        let dns_addr = server.dns_addrs[0];

        // With no SSE client and querylog disabled, the hot-path log flag must be inactive.
        assert!(!server.resolver.plugin_hot_set().logs.is_active());

        // 1. Unauthenticated request is rejected with 401 before upgrading.
        let unauth = roundtrip(
            http_addr,
            &["GET /api/v1/events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"],
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401 "), "{unauth}");

        // 2. Authenticated SSE stream with ?client=127.0.0.1&blocked=1 upgrades cleanly.
        let mut sse = tokio::net::TcpStream::connect(http_addr).await.unwrap();
        sse.write_all(
            b"GET /api/v1/events?client=127.0.0.1&blocked=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer sse-secret-tok\r\nAccept: text/event-stream\r\n\r\n",
        )
        .await
        .unwrap();

        let mut received = String::new();
        let mut chunk = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !received.contains(": ping\n\n") && tokio::time::Instant::now() < deadline {
            let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "unexpected EOF waiting for SSE headers");
            received.push_str(&String::from_utf8_lossy(&chunk[..n]));
        }
        assert!(received.starts_with("HTTP/1.1 200 OK\r\n"), "{received}");
        assert!(
            received
                .to_ascii_lowercase()
                .contains("content-type: text/event-stream"),
            "{received}"
        );
        assert!(server.resolver.plugin_hot_set().logs.is_active());

        // 3. Send one allowed query (filtered out by blocked=1) and one blocked query.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut reply = [0u8; 512];
        client
            .send_to(&make_dns_query(1, "allowed.test."), dns_addr)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        client
            .send_to(&make_dns_query(2, "blocked.test."), dns_addr)
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();

        // 4. Trigger reload status event as well.
        server.reload().await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !(received.contains("blocked.test") && received.contains("\"kind\":\"reload\""))
            && tokio::time::Instant::now() < deadline
        {
            let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "unexpected EOF waiting for SSE events");
            received.push_str(&String::from_utf8_lossy(&chunk[..n]));
        }
        assert!(received.contains("event: query"), "{received}");
        assert!(received.contains("blocked.test"), "{received}");
        assert!(!received.contains("allowed.test"), "{received}");
        assert!(received.contains("event: status"), "{received}");
        assert!(received.contains("\"kind\":\"reload\""), "{received}");

        drop(sse);
        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&d);
    }
}
