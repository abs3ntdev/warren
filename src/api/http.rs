//! hyper glue: `/api/v1/*` requests to [`super::handle`]. Body capped at 4 MiB.

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};

use super::{ApiRequest, AppState, RESPONSE_HEADERS, cors_headers, handle, is_preflight};

const MAX_BODY: usize = 4 << 20;

pub async fn serve(state: &AppState, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let hdr = |n: http::header::HeaderName| req.headers().get(n).and_then(|v| v.to_str().ok()).map(String::from);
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
        body: vec![],
    };
    let resp = match Limited::new(req.into_body(), MAX_BODY).collect().await {
        Ok(c) => {
            r.body = c.to_bytes().to_vec();
            handle(state, r).await
        }
        Err(_) => super::ApiResponse { status: 413, body: Some(serde_json::json!({"error": {"code": "payload_too_large", "message": "request body over 4 MiB"}})) },
    };
    for (k, v) in RESPONSE_HEADERS {
        b = b.header(*k, *v);
    }
    let body = resp.body.map(|v| Bytes::from(v.to_string())).unwrap_or_default();
    b.status(resp.status).body(Full::new(body)).expect("valid response")
}
