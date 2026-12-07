//! Embedded web UI (`ui/build`, the SvelteKit static SPA) served on `server.http_listen`.
//!
//! `build.rs` points `WARREN_UI_DIR` at `ui/build` when it was built before cargo, else at a
//! generated placeholder page, so the UI always ships in the same binary as the server.
//! Routing (see `server::serve_http_with`): `/api/*`, `/health`, `/metrics` and `/plugins/*`
//! win; any other GET/HEAD is a file from the bundle, or `index.html` for unknown non-file
//! paths (SPA client-side routes). Disable with `api.ui: false`.

use std::borrow::Cow;
use std::io::Write;
use std::sync::OnceLock;

use base64::Engine;
use http_body_util::Full;
use hyper::body::Bytes;
use sha2::{Digest, Sha256};

const GZIP_MIN_BYTES: usize = 1024;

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

/// Extract `'sha256-...'` hashes of every inline `<script>` block (without `src=`) from an HTML
/// document so CSP can allow SvelteKit's bootstrap and the theme script without `'unsafe-inline'`.
fn inline_script_hashes(html: &str) -> Vec<String> {
    let mut hashes = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<script") {
        let start = pos + rel;
        let after = start + "<script".len();
        // Ensure `<script` is followed by whitespace, `>`, or `/` (not `<scriptfoo`).
        if lower
            .as_bytes()
            .get(after)
            .is_some_and(|b| !b.is_ascii_whitespace() && *b != b'>' && *b != b'/')
        {
            pos = after;
            continue;
        }
        let Some(gt_rel) = lower[after..].find('>') else {
            break;
        };
        let attrs = &lower[after..after + gt_rel];
        let body_start = after + gt_rel + 1;
        let Some(end_rel) = lower[body_start..].find("</script>") else {
            break;
        };
        let body_end = body_start + end_rel;
        // Skip external `<script src="...">` tags and empty tags.
        let has_src = attrs
            .split_whitespace()
            .any(|tok| tok.starts_with("src=") || tok == "src" || tok.contains("src="));
        if !has_src && body_end > body_start {
            let digest = Sha256::digest(&html.as_bytes()[body_start..body_end]);
            let b64 = base64::engine::general_purpose::STANDARD.encode(digest);
            let token = format!("'sha256-{b64}'");
            if !hashes.contains(&token) {
                hashes.push(token);
            }
        }
        pos = body_end + "</script>".len();
    }
    hashes
}

/// Content-Security-Policy header value derived once from the embedded HTML assets.
fn csp() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        let mut hashes = Vec::new();
        for name in Assets::iter() {
            if name.ends_with(".html")
                && let Some(file) = Assets::get(&name)
                && let Ok(html) = std::str::from_utf8(&file.data)
            {
                for h in inline_script_hashes(html) {
                    if !hashes.contains(&h) {
                        hashes.push(h);
                    }
                }
            }
        }
        let mut script_src = String::from("'self'");
        for h in hashes {
            script_src.push(' ');
            script_src.push_str(&h);
        }
        format!(
            "default-src 'self'; script-src {script_src}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
        )
    })
}

fn with_security_headers(b: http::response::Builder) -> http::response::Builder {
    b.header("content-security-policy", csp())
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("x-content-type-options", "nosniff")
}

/// True when `Accept-Encoding` permits `gzip` (with non-zero quality weight).
pub(crate) fn accepts_gzip(header: Option<&str>) -> bool {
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

/// Weak ETag comparison per RFC 9110 §13.1.2 for `If-None-Match`.
fn etag_matches(if_none_match: Option<&str>, etag: &str) -> bool {
    let Some(hdr) = if_none_match else {
        return false;
    };
    fn strip_weak(t: &str) -> &str {
        let t = t.trim();
        t.strip_prefix("W/").unwrap_or(t)
    }
    let target = strip_weak(etag);
    hdr.split(',')
        .map(str::trim)
        .any(|tag| tag == "*" || strip_weak(tag) == target)
}

fn is_compressible(mime: &mime_guess::Mime) -> bool {
    mime.type_() == mime_guess::mime::TEXT
        || matches!(
            mime.subtype().as_str(),
            "javascript" | "json" | "svg" | "wasm" | "xml"
        )
        || mime.suffix().is_some_and(|s| s == "xml" || s == "json")
}

fn gzip_bytes(data: &[u8]) -> Option<Vec<u8>> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).ok()?;
    enc.finish().ok()
}

/// Response for a UI request (GET/HEAD on a non-reserved path).
pub fn serve(
    method: &http::Method,
    path: &str,
    if_none_match: Option<&str>,
    accept_encoding: Option<&str>,
) -> hyper::Response<Full<Bytes>> {
    let resp = with_security_headers(hyper::Response::builder());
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
    let mime = mime_guess::from_path(&name).first_or_octet_stream();
    let ctype = if mime.type_() == mime_guess::mime::TEXT
        || mime.subtype() == mime_guess::mime::JAVASCRIPT
        || mime.subtype() == mime_guess::mime::JSON
    {
        format!("{}; charset=utf-8", mime.essence_str())
    } else {
        mime.essence_str().to_string()
    };
    let cache = if name.starts_with("_app/immutable/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let compressible = is_compressible(&mime) && file.data.len() >= GZIP_MIN_BYTES;
    let use_gzip = compressible && accepts_gzip(accept_encoding);
    let base_hash = hex::encode(&file.metadata.sha256_hash()[..16]);
    let etag = if use_gzip {
        format!("\"{base_hash}-gzip\"")
    } else {
        format!("\"{base_hash}\"")
    };

    let mut resp = resp
        .header(http::header::CACHE_CONTROL, cache)
        .header(http::header::ETAG, &etag);
    if compressible {
        resp = resp.header(http::header::VARY, "Accept-Encoding");
    }
    if etag_matches(if_none_match, &etag) {
        return resp
            .status(http::StatusCode::NOT_MODIFIED)
            .body(Full::new(Bytes::new()))
            .expect("valid response");
    }

    let (body, encoded_gzip) = if use_gzip {
        match gzip_bytes(&file.data) {
            Some(gz) => (Bytes::from(gz), true),
            None => (
                match file.data {
                    Cow::Borrowed(b) => Bytes::from_static(b),
                    Cow::Owned(v) => Bytes::from(v),
                },
                false,
            ),
        }
    } else {
        (
            match file.data {
                Cow::Borrowed(b) => Bytes::from_static(b),
                Cow::Owned(v) => Bytes::from(v),
            },
            false,
        )
    };
    if encoded_gzip {
        resp = resp.header(http::header::CONTENT_ENCODING, "gzip");
    }
    let len = body.len();
    let body = if method == http::Method::HEAD {
        Bytes::new()
    } else {
        body
    };
    resp.status(http::StatusCode::OK)
        .header(http::header::CONTENT_TYPE, ctype)
        .header(http::header::CONTENT_LENGTH, len)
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
    use std::io::Read;

    use super::*;
    use http_body_util::BodyExt;

    async fn get(path: &str) -> (u16, String, String, String) {
        let r = serve(&http::Method::GET, path, None, None);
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
        assert_eq!(serve(&http::Method::POST, "/", None, None).status(), 405);
        let r = serve(&http::Method::HEAD, "/", None, None);
        assert_eq!(r.status(), 200);
    }

    #[tokio::test]
    async fn security_headers_etag_304_and_gzip() {
        let r = serve(&http::Method::GET, "/", None, None);
        assert_eq!(r.status(), 200);
        let csp_val = r.headers()["content-security-policy"].to_str().unwrap();
        assert!(
            csp_val.contains("default-src 'self'")
                && csp_val.contains("frame-ancestors 'none'")
                && csp_val.contains("base-uri 'self'")
                && csp_val.contains("object-src 'none'")
                && !csp_val.contains("script-src 'self' 'unsafe-inline'"),
            "{csp_val}"
        );
        assert_eq!(r.headers()["x-frame-options"], "DENY");
        assert_eq!(r.headers()["referrer-policy"], "no-referrer");
        assert_eq!(r.headers()["x-content-type-options"], "nosniff");
        let etag = r.headers()[http::header::ETAG]
            .to_str()
            .unwrap()
            .to_string();
        let raw_body = r.into_body().collect().await.unwrap().to_bytes();

        // Matching If-None-Match (exact and weak) -> 304 with empty body.
        let r304 = serve(&http::Method::GET, "/", Some(&etag), None);
        assert_eq!(r304.status(), 304);
        assert_eq!(r304.headers()[http::header::ETAG], etag.as_str());
        assert_eq!(r304.headers()[http::header::CACHE_CONTROL], "no-cache");
        assert!(
            r304.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
        let weak = format!("W/{etag}");
        assert_eq!(
            serve(&http::Method::GET, "/", Some(&weak), None).status(),
            304
        );

        // Gzip compression for compressible assets >= 1 KiB.
        if raw_body.len() >= GZIP_MIN_BYTES {
            let rgz = serve(&http::Method::GET, "/", None, Some("br, gzip;q=0.8"));
            assert_eq!(rgz.status(), 200);
            assert_eq!(rgz.headers()[http::header::CONTENT_ENCODING], "gzip");
            assert_eq!(rgz.headers()[http::header::VARY], "Accept-Encoding");
            let gz_etag = rgz.headers()[http::header::ETAG]
                .to_str()
                .unwrap()
                .to_string();
            assert_ne!(gz_etag, etag);
            assert!(gz_etag.ends_with("-gzip\""), "{gz_etag}");
            let gz_bytes = rgz.into_body().collect().await.unwrap().to_bytes();
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(&gz_bytes[..])
                .read_to_end(&mut decoded)
                .unwrap();
            assert_eq!(decoded, raw_body.as_ref());
            // Matching gzip ETag -> 304.
            assert_eq!(
                serve(&http::Method::GET, "/", Some(&gz_etag), Some("gzip")).status(),
                304
            );
            // gzip;q=0 disables gzip.
            let rnogz = serve(&http::Method::GET, "/", None, Some("gzip;q=0"));
            assert!(
                rnogz
                    .headers()
                    .get(http::header::CONTENT_ENCODING)
                    .is_none()
            );
        }
    }

    #[test]
    fn inline_script_hash_extraction() {
        let html = r#"<html><head><script>console.log(1);</script><script src="/a.js"></script></head></html>"#;
        let hashes = inline_script_hashes(html);
        assert_eq!(hashes.len(), 1);
        assert!(hashes[0].starts_with("'sha256-"), "{hashes:?}");
    }
}
