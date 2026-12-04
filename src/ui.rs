//! Embedded web UI (`ui/build`, the SvelteKit static SPA) served on `server.http_listen`.
//!
//! `build.rs` points `WARREN_UI_DIR` at `ui/build` when it was built before cargo, else at a
//! generated placeholder page, so the UI always ships in the same binary as the server.
//! Routing (see `server::serve_http_with`): `/api/*`, `/health`, `/metrics` and `/plugins/*`
//! win; any other GET/HEAD is a file from the bundle, or `index.html` for unknown non-file
//! paths (SPA client-side routes). Disable with `api.ui: false`.

use std::borrow::Cow;

use http_body_util::Full;
use hyper::body::Bytes;

#[derive(rust_embed::RustEmbed)]
#[folder = "$WARREN_UI_DIR"]
struct Assets;

/// Paths owned by the server, never served from the UI bundle.
pub fn reserved(path: &str) -> bool {
    path == "/health"
        || path == "/metrics"
        || path == "/api"
        || path.starts_with("/api/")
        || path.starts_with("/plugins/")
}

/// True when the binary carries the real UI build (not the placeholder page).
pub fn is_built() -> bool {
    Assets::get("_app/version.json").is_some()
}

/// Response for a UI request (GET/HEAD on a non-reserved path).
pub fn serve(method: &http::Method, path: &str) -> hyper::Response<Full<Bytes>> {
    let resp = hyper::Response::builder();
    if method != http::Method::GET && method != http::Method::HEAD {
        return resp
            .status(http::StatusCode::METHOD_NOT_ALLOWED)
            .header(http::header::ALLOW, "GET, HEAD")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(
                b"{\"error\":\"method not allowed\"}",
            )))
            .expect("valid response");
    }
    let rel = path.trim_start_matches('/');
    // Exact file, `dir/index.html` (prerendered pages), else the SPA shell for route-like paths.
    let (name, file) = match lookup(rel) {
        Some(x) => x,
        None if is_file_like(rel) => {
            return resp
                .status(http::StatusCode::NOT_FOUND)
                .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .header(http::header::CACHE_CONTROL, "no-cache")
                .body(Full::new(Bytes::from_static(b"not found")))
                .expect("valid response");
        }
        None => (
            "index.html".to_string(),
            Assets::get("index.html").expect("index.html embedded"),
        ),
    };
    let ctype = mime_guess::from_path(&name).first_or_octet_stream();
    let ctype = if ctype.type_() == mime_guess::mime::TEXT
        || ctype.subtype() == mime_guess::mime::JAVASCRIPT
        || ctype.subtype() == mime_guess::mime::JSON
    {
        format!("{}; charset=utf-8", ctype.essence_str())
    } else {
        ctype.essence_str().to_string()
    };
    let cache = if name.starts_with("_app/immutable/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let etag = format!("\"{}\"", hex::encode(&file.metadata.sha256_hash()[..16]));
    let body = match file.data {
        Cow::Borrowed(b) => Bytes::from_static(b),
        Cow::Owned(v) => Bytes::from(v),
    };
    let len = body.len();
    let body = if method == http::Method::HEAD {
        Bytes::new()
    } else {
        body
    };
    resp.status(http::StatusCode::OK)
        .header(http::header::CONTENT_TYPE, ctype)
        .header(http::header::CACHE_CONTROL, cache)
        .header(http::header::ETAG, etag)
        .header(http::header::CONTENT_LENGTH, len)
        .header("x-content-type-options", "nosniff")
        .body(Full::new(body))
        .expect("valid response")
}

/// `(embedded name, file)` for an exact file or a directory's `index.html`.
fn lookup(rel: &str) -> Option<(String, rust_embed::EmbeddedFile)> {
    if rel.split('/').any(|s| s == "..") {
        return None;
    }
    if !rel.is_empty()
        && let Some(f) = Assets::get(rel)
    {
        return Some((rel.to_string(), f));
    }
    let idx = match rel.trim_end_matches('/') {
        "" => "index.html".to_string(),
        d => format!("{d}/index.html"),
    };
    Assets::get(&idx).map(|f| (idx, f))
}

/// Paths that look like assets (last segment has a known file extension) 404 instead of returning
/// the SPA shell, so a missing `.js` never comes back as HTML. `/_app/*` is always an asset path.
/// Route params such as IPs (`/clients/192.168.0.5`) or names (`/devices/nas.lan`) still get the shell.
fn is_file_like(rel: &str) -> bool {
    rel.starts_with("_app/")
        || rel
            .rsplit('/')
            .next()
            .and_then(|s| s.rsplit_once('.'))
            .is_some_and(|(_, ext)| mime_guess::from_ext(ext).first().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn get(path: &str) -> (u16, String, String, String) {
        let r = serve(&http::Method::GET, path);
        let h = |n| {
            r.headers()
                .get(n)
                .map(|v| v.to_str().unwrap().to_string())
                .unwrap_or_default()
        };
        let (ct, cc) = (
            h(http::header::CONTENT_TYPE),
            h(http::header::CACHE_CONTROL),
        );
        let st = r.status().as_u16();
        let body = String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes())
            .into_owned();
        (st, ct, cc, body)
    }

    #[test]
    fn reserved_paths() {
        for p in [
            "/api",
            "/api/v1/status",
            "/api/other",
            "/health",
            "/metrics",
            "/plugins/x/y",
        ] {
            assert!(reserved(p), "{p}");
        }
        for p in [
            "/",
            "/querylog",
            "/_app/immutable/x.js",
            "/apix",
            "/healthz",
        ] {
            assert!(!reserved(p), "{p}");
        }
    }

    #[tokio::test]
    async fn index_and_spa_fallback() {
        let (st, ct, cc, body) = get("/").await;
        assert_eq!(st, 200);
        assert_eq!(ct, "text/html; charset=utf-8");
        assert_eq!(cc, "no-cache");
        assert!(body.contains("<html"), "{body}");
        let (st, ct, _, deep) = get("/clients/192.168.0.5").await;
        assert_eq!((st, ct.as_str()), (200, "text/html; charset=utf-8"));
        assert_eq!(deep, body);
        assert_eq!(get("/devices/nas.lan").await.0, 200);
    }

    #[tokio::test]
    async fn missing_assets_404() {
        assert_eq!(get("/_app/immutable/nope.js").await.0, 404);
        assert_eq!(get("/missing.png").await.0, 404);
        assert_eq!(get("/../Cargo.toml").await.0, 404);
    }

    #[tokio::test]
    async fn assets_have_types_and_cache() {
        // Only with the real build embedded (the placeholder has no assets).
        let Some(js) =
            Assets::iter().find(|n| n.starts_with("_app/immutable/") && n.ends_with(".js"))
        else {
            return;
        };
        let (st, ct, cc, _) = get(&format!("/{js}")).await;
        assert_eq!(st, 200);
        assert_eq!(ct, "text/javascript; charset=utf-8");
        assert_eq!(cc, "public, max-age=31536000, immutable");
        if Assets::get("favicon.svg").is_some() {
            assert_eq!(get("/favicon.svg").await.1, "image/svg+xml");
        }
    }

    #[test]
    fn non_get_rejected() {
        assert_eq!(serve(&http::Method::POST, "/").status(), 405);
        let r = serve(&http::Method::HEAD, "/");
        assert_eq!(r.status(), 200);
    }
}
