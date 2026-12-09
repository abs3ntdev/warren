//! hyper glue: `/api/v1/*` requests to [`super::handle`]. Body capped at 4 MiB.

use std::convert::Infallible;
use std::io::Write;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use http_body_util::{BodyExt, Either, Full, Limited, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::{Request, Response};

use super::{ApiRequest, AppState, RESPONSE_HEADERS, cors_headers, handle, is_preflight, pre_auth};

const MAX_BODY: usize = 4 << 20;
const GZIP_MIN_BYTES: usize = 4096;
const SSE_HEARTBEAT_SECS: u64 = 15;

pub type SseStream = Pin<Box<dyn futures::Stream<Item = Result<Frame<Bytes>, Infallible>> + Send>>;
pub type HttpBody = Either<Full<Bytes>, StreamBody<SseStream>>;

pub fn is_events_path(path: &str) -> bool {
    path == "/api/v1/events" || path == "/api/v1/events/"
}

/// Authenticated Server-Sent Events stream (`GET /api/v1/events`).
/// Supports optional query parameters `client=<ip>` and `blocked=1`.
/// Rejects disabled API (`503`) and unauthenticated callers (`401`) before upgrading.
pub fn serve_events<G: Send + 'static>(
    state: &AppState,
    req: Request<Incoming>,
    stop: tokio::sync::watch::Receiver<bool>,
    guard: G,
) -> Response<HttpBody> {
    let hdr = |n: http::header::HeaderName| {
        req.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(String::from)
    };
    let cors = cors_headers(state, hdr(http::header::ORIGIN).as_deref());
    let mut b = Response::builder();
    for (k, v) in &cors {
        b = b.header(*k, v);
    }
    if is_preflight(req.method().as_str()) {
        return b
            .status(204)
            .header("x-content-type-options", "nosniff")
            .body(Either::Left(Full::default()))
            .expect("valid response");
    }
    if req.method() != http::Method::GET {
        for (k, v) in RESPONSE_HEADERS {
            b = b.header(*k, *v);
        }
        return b
            .status(405)
            .header(http::header::ALLOW, "GET")
            .body(Either::Left(Full::new(Bytes::from_static(
                br#"{"error":{"code":"method_not_allowed","message":"use GET"}}"#,
            ))))
            .expect("valid response");
    }
    let auth = state.auth();
    if auth.is_empty() {
        for (k, v) in RESPONSE_HEADERS {
            b = b.header(*k, *v);
        }
        return b
            .status(503)
            .body(Either::Left(Full::new(Bytes::from_static(
                br#"{"error":{"code":"service_unavailable","message":"management API disabled"}}"#,
            ))))
            .expect("valid response");
    }
    let authorization = hdr(http::header::AUTHORIZATION);
    if auth.authenticate(authorization.as_deref()).is_none() {
        for (k, v) in RESPONSE_HEADERS {
            b = b.header(*k, *v);
        }
        return b
            .status(401)
            .body(Either::Left(Full::new(Bytes::from_static(
                br#"{"error":{"code":"unauthorized","message":"missing or invalid bearer token"}}"#,
            ))))
            .expect("valid response");
    }

    let mut client_filter: Option<String> = None;
    let mut blocked_only = false;
    for (k, v) in form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes()) {
        match k.as_ref() {
            "client" => {
                let s = v.trim();
                if !s.is_empty() {
                    client_filter = Some(
                        s.parse::<IpAddr>()
                            .map(|ip| ip.to_string())
                            .unwrap_or_else(|_| s.to_string()),
                    );
                }
            }
            "blocked" => {
                blocked_only = matches!(v.trim(), "1" | "true" | "yes");
            }
            _ => {}
        }
    }

    let rx = state.server.events_tx.subscribe();
    let logs = state.server.resolver.plugin_hot_set().logs.clone();
    logs.refresh_active();

    struct SseState<G> {
        rx: Option<tokio::sync::broadcast::Receiver<warren_plugins::bg::SseEvent>>,
        logs: warren_plugins::bg::LogSinks,
        stop: tokio::sync::watch::Receiver<bool>,
        heartbeat: tokio::time::Interval,
        client_filter: Option<String>,
        blocked_only: bool,
        initial_sent: bool,
        _guard: G,
    }

    impl<G> Drop for SseState<G> {
        fn drop(&mut self) {
            self.rx.take();
            self.logs.refresh_active();
        }
    }

    let period = Duration::from_secs(SSE_HEARTBEAT_SECS);
    let mut heartbeat = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let sse_state = SseState {
        rx: Some(rx),
        logs,
        stop,
        heartbeat,
        client_filter,
        blocked_only,
        initial_sent: false,
        _guard: guard,
    };

    let stream: SseStream = Box::pin(futures::stream::unfold(sse_state, |mut st| async move {
        if !st.initial_sent {
            st.initial_sent = true;
            if *st.stop.borrow() {
                return None;
            }
            return Some((Ok(Frame::data(Bytes::from_static(b": ping\n\n"))), st));
        }
        loop {
            let rx = st.rx.as_mut()?;
            tokio::select! {
                res = st.stop.changed() => {
                    if res.is_err() || *st.stop.borrow() {
                        return None;
                    }
                }
                _ = st.heartbeat.tick() => {
                    return Some((Ok(Frame::data(Bytes::from_static(b": ping\n\n"))), st));
                }
                ev = rx.recv() => {
                    match ev {
                        Ok(ev) => {
                            if !sse_matches(&ev, st.client_filter.as_deref(), st.blocked_only) {
                                continue;
                            }
                            let frame = format!("event: {}\ndata: {}\n\n", ev.event, ev.data);
                            return Some((Ok(Frame::data(Bytes::from(frame))), st));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    }
                }
            }
        }
    }));

    b.status(200)
        .header(http::header::CONTENT_TYPE, "text/event-stream")
        .header(http::header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no")
        .header("x-content-type-options", "nosniff")
        .body(Either::Right(StreamBody::new(stream)))
        .expect("valid response")
}

fn sse_matches(
    ev: &warren_plugins::bg::SseEvent,
    client_filter: Option<&str>,
    blocked_only: bool,
) -> bool {
    if ev.event != "query" || (client_filter.is_none() && !blocked_only) {
        return true;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev.data) else {
        return false;
    };
    if let Some(target) = client_filter {
        let ev_client = v.get("client").and_then(|c| c.as_str()).unwrap_or("");
        let norm = ev_client
            .parse::<IpAddr>()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| ev_client.to_string());
        if norm != target {
            return false;
        }
    }
    !blocked_only || v.get("result").and_then(|r| r.as_str()) == Some("blocked")
}

pub async fn serve(
    state: &AppState,
    req: Request<Incoming>,
    peer: Option<IpAddr>,
) -> Response<Full<Bytes>> {
    let hdr = |n: http::header::HeaderName| {
        req.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(String::from)
    };
    let cors = cors_headers(state, hdr(http::header::ORIGIN).as_deref());
    let mut b = Response::builder();
    for (k, v) in &cors {
        b = b.header(*k, v);
    }
    if is_preflight(req.method().as_str()) {
        return b
            .status(204)
            .header("x-content-type-options", "nosniff")
            .body(Full::default())
            .expect("valid response");
    }
    let accept_encoding = hdr(http::header::ACCEPT_ENCODING);
    let xff_values: Vec<&str> = req
        .headers()
        .get_all(http::header::HeaderName::from_static("x-forwarded-for"))
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let client = client_ip(state, peer, xff_values.into_iter());
    let mut r = ApiRequest {
        method: req.method().as_str().to_string(),
        path: req.uri().path().to_string(),
        query: req.uri().query().unwrap_or("").to_string(),
        authorization: hdr(http::header::AUTHORIZATION),
        client_ip: client,
        cookie: hdr(http::header::COOKIE),
        origin: hdr(http::header::ORIGIN),
        body: vec![],
    };
    // Reject disabled API / unauthenticated / forbidden requests BEFORE buffering any request body.
    let resp = if let Some(early) = pre_auth(state, &r.method, &r.path, r.authorization.as_deref())
    {
        early
    } else {
        // Plugin uploads may be larger (admin only, capped by `api.plugin_max_mb`).
        let max = if super::plugins::is_upload(req.method(), &r.path) {
            MAX_BODY.max((state.plugin_max_mb() as usize) << 20)
        } else {
            MAX_BODY
        };
        match Limited::new(req.into_body(), max).collect().await {
            Ok(c) => {
                r.body = c.to_bytes().to_vec();
                handle(state, r).await
            }
            Err(_) => super::ApiResponse {
                status: 413,
                body: Some(
                    serde_json::json!({"error": {"code": "payload_too_large", "message": format!("request body over {} MiB", max >> 20)}}),
                ),
                raw: None,
                headers: vec![],
            },
        }
    };
    for (k, v) in &resp.headers {
        b = b.header(*k, v);
    }
    if let Some(raw) = resp.raw {
        b = b
            .header("cache-control", "no-store")
            .header("content-type", raw.content_type)
            .header("x-content-type-options", "nosniff");
        if let Some(f) = &raw.filename {
            b = b.header(
                "content-disposition",
                format!("attachment; filename=\"{}\"", sanitize_filename(f)),
            );
        }
        return b
            .status(resp.status)
            .body(Full::new(Bytes::from(raw.bytes)))
            .expect("valid response");
    }
    for (k, v) in RESPONSE_HEADERS {
        b = b.header(*k, *v);
    }
    let body_bytes = resp
        .body
        .map(|v| v.to_string().into_bytes())
        .unwrap_or_default();
    let body = if body_bytes.len() > GZIP_MIN_BYTES {
        b = b.header(http::header::VARY, "Accept-Encoding");
        if accepts_gzip(accept_encoding.as_deref())
            && let Some(gz) = gzip_bytes(&body_bytes)
        {
            b = b.header(http::header::CONTENT_ENCODING, "gzip");
            Bytes::from(gz)
        } else {
            Bytes::from(body_bytes)
        }
    } else {
        Bytes::from(body_bytes)
    };
    b.status(resp.status)
        .body(Full::new(body))
        .expect("valid response")
}

fn gzip_bytes(data: &[u8]) -> Option<Vec<u8>> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).ok()?;
    enc.finish().ok()
}

/// Strip characters that could inject headers or break quoted `Content-Disposition` filenames.
pub(crate) fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '"' | '\\' | '/' | '\0') && !c.is_control())
        .collect();
    if cleaned.is_empty() {
        "download".into()
    } else {
        cleaned
    }
}

/// The TCP peer, or for a peer in `api.trusted_proxies` the rightmost non-trusted IP across all
/// `X-Forwarded-For` header values (iterated right-to-left).
fn client_ip<'a>(
    state: &AppState,
    peer: Option<IpAddr>,
    xff_values: impl DoubleEndedIterator<Item = &'a str>,
) -> Option<IpAddr> {
    client_ip_from_xff(&state.trusted_proxies(), peer, xff_values)
}

fn client_ip_from_xff<'a>(
    trusted: &[ipnet::IpNet],
    peer: Option<IpAddr>,
    xff_values: impl DoubleEndedIterator<Item = &'a str>,
) -> Option<IpAddr> {
    let p = peer?;
    if !trusted.iter().any(|n| n.contains(&p)) {
        return Some(p);
    }
    let mut last_trusted = None;
    for val in xff_values.rev() {
        for raw in val.rsplit(',') {
            let s = raw.trim();
            if s.is_empty() {
                continue;
            }
            let Ok(ip) = s.parse::<IpAddr>() else {
                return Some(last_trusted.unwrap_or(p));
            };
            if trusted.iter().any(|n| n.contains(&ip)) {
                last_trusted = Some(ip);
            } else {
                return Some(ip);
            }
        }
    }
    Some(last_trusted.unwrap_or(p))
}

/// True when `Accept-Encoding` permits `gzip` (with non-zero quality weight).
fn accepts_gzip(header: Option<&str>) -> bool {
    let Some(h) = header else { return false };
    for item in h.split(',') {
        let mut parts = item.split(';').map(str::trim);
        let Some(enc) = parts.next() else { continue };
        if !enc.eq_ignore_ascii_case("gzip") && !enc.eq_ignore_ascii_case("x-gzip") {
            continue;
        }
        let mut allowed = true;
        for param in parts {
            if let Some(q) = param
                .strip_prefix("q=")
                .or_else(|| param.strip_prefix("Q="))
                && let Ok(v) = q.trim().parse::<f32>()
                && v <= 0.0
            {
                allowed = false;
            }
        }
        if allowed {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xff_multi_header_and_trusted_proxy_stripping() {
        let trusted: Vec<ipnet::IpNet> = vec!["10.0.0.0/24".parse().unwrap()];
        let proxy: IpAddr = "10.0.0.1".parse().unwrap();
        let direct: IpAddr = "203.0.113.9".parse().unwrap();

        // Untrusted peer: XFF is completely ignored.
        assert_eq!(
            client_ip_from_xff(&trusted, Some(direct), ["1.2.3.4"].into_iter()),
            Some(direct)
        );
        // Multi-header spoofing: attacker sent first header, proxies appended second header.
        // Right-to-left walk strips trusted 10.0.0.2 and returns real client 198.51.100.7.
        assert_eq!(
            client_ip_from_xff(
                &trusted,
                Some(proxy),
                ["1.1.1.1", "198.51.100.7, 10.0.0.2"].into_iter()
            ),
            Some("198.51.100.7".parse().unwrap())
        );
        // Malformed entry stops the walk rather than trusting earlier spoofed entries.
        assert_eq!(
            client_ip_from_xff(
                &trusted,
                Some(proxy),
                ["1.1.1.1", "not-an-ip, 10.0.0.2"].into_iter()
            ),
            Some("10.0.0.2".parse().unwrap())
        );
        // All trusted chain returns leftmost trusted proxy IP.
        assert_eq!(
            client_ip_from_xff(&trusted, Some(proxy), ["10.0.0.5, 10.0.0.2"].into_iter()),
            Some("10.0.0.5".parse().unwrap())
        );
    }

    #[test]
    fn filename_sanitization_and_is_upload() {
        assert_eq!(
            sanitize_filename("a\"b\r\nX-Evil: 1/..\\c.txt"),
            "abX-Evil: 1..c.txt"
        );
        assert_eq!(sanitize_filename("\r\n\"/\\"), "download");
        assert!(super::super::plugins::is_upload(
            &http::Method::POST,
            "/api/v1/plugins/upload"
        ));
        assert!(!super::super::plugins::is_upload(
            &http::Method::GET,
            "/api/v1/plugins/upload"
        ));
        assert!(!super::super::plugins::is_upload(
            &http::Method::POST,
            "/api/v1/other/api/v1/plugins/upload"
        ));
    }
}
