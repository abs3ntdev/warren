//! hyper glue: `/api/v1/*` requests to [`super::handle`]. Body capped at 4 MiB.

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};

use super::{ApiRequest, AppState, RESPONSE_HEADERS, cors_headers, handle, is_preflight};

const MAX_BODY: usize = 4 << 20;

pub async fn serve(
    state: &AppState,
    req: Request<Incoming>,
    peer: Option<std::net::IpAddr>,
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
        return b.status(204).body(Full::default()).expect("valid response");
    }
    let mut r = ApiRequest {
        method: req.method().as_str().to_string(),
        path: req.uri().path().to_string(),
        query: req.uri().query().unwrap_or("").to_string(),
        authorization: hdr(http::header::AUTHORIZATION),
        client_ip: client_ip(
            state,
            peer,
            hdr(http::header::HeaderName::from_static("x-forwarded-for")).as_deref(),
        ),
        cookie: hdr(http::header::COOKIE),
        origin: hdr(http::header::ORIGIN),
        body: vec![],
    };
    // Plugin uploads may be larger (admin only, capped by `api.plugin_max_mb`).
    let max = if super::plugins::is_upload(&r.path) {
        MAX_BODY.max((state.plugin_max_mb() as usize) << 20)
    } else {
        MAX_BODY
    };
    let resp = match Limited::new(req.into_body(), max).collect().await {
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
    };
    for (k, v) in &resp.headers {
        b = b.header(*k, v);
    }
    if let Some(raw) = resp.raw {
        b = b
            .header("cache-control", "no-store")
            .header("content-type", raw.content_type);
        if let Some(f) = &raw.filename {
            b = b.header(
                "content-disposition",
                format!("attachment; filename=\"{f}\""),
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
    let body = resp
        .body
        .map(|v| Bytes::from(v.to_string()))
        .unwrap_or_default();
    b.status(resp.status)
        .body(Full::new(body))
        .expect("valid response")
}

/// The TCP peer, or for a peer in `api.trusted_proxies` the last `X-Forwarded-For` entry.
fn client_ip(
    state: &AppState,
    peer: Option<std::net::IpAddr>,
    xff: Option<&str>,
) -> Option<std::net::IpAddr> {
    let p = peer?;
    let trusted = state.trusted_proxies();
    if trusted.iter().any(|n| n.contains(&p))
        && let Some(ip) = xff
            .and_then(|x| x.rsplit(',').next())
            .and_then(|s| s.trim().parse().ok())
    {
        return Some(ip);
    }
    Some(p)
}
