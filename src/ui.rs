//! The built interface. A path is a file inside the directory or, without an extension, a route of
//! the interface itself, which is `index.html`'s to draw.

use axum::{
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use std::path::{Component, Path};

const NO_INDEX: &str = "noindex, nofollow, noarchive, nosnippet, noimageindex";

/// Whether the browser takes a gzip answer. A weight of zero refuses it.
fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|item| {
            let (coding, weight) = item.split_once(';').unwrap_or((item, "q=1"));
            coding.trim().eq_ignore_ascii_case("gzip")
                && weight
                    .trim()
                    .strip_prefix("q=")
                    .and_then(|weight| weight.parse::<f32>().ok())
                    .is_some_and(|weight| weight > 0.0)
        })
}

/// The gzip copy the package keeps beside a file, when the browser takes it and it is there.
async fn compressed(file: &Path, headers: &HeaderMap) -> Option<Vec<u8>> {
    if !accepts_gzip(headers) {
        return None;
    }
    let mut copy = file.as_os_str().to_owned();
    copy.push(".gz");
    tokio::fs::read(copy).await.ok()
}

/// Answers with the file of `path`, or with its gzip copy when `accepted`, the headers of the request,
/// allow it.
pub async fn serve(root: &Path, method: &Method, path: &str, accepted: &HeaderMap) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    let relative = Path::new(path.trim_start_matches('/'));
    if !relative
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        return StatusCode::NOT_FOUND.into_response();
    }

    let file = root.join(relative);
    let file = if tokio::fs::metadata(&file)
        .await
        .is_ok_and(|found| found.is_file())
    {
        file
    } else if relative.extension().is_none() {
        root.join("index.html")
    } else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let gzip = compressed(&file, accepted).await;
    let encoded = gzip.is_some();
    let bytes = match gzip {
        Some(bytes) => bytes,
        None => match tokio::fs::read(&file).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return StatusCode::NOT_FOUND.into_response()
            }
            Err(error) => {
                eprintln!("cannot read {}: {error}", file.display());
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        },
    };
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime(&file)));
    headers.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    if encoded {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }

    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if relative.starts_with("assets") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        }),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );

    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert("x-robots-tag", HeaderValue::from_static(NO_INDEX));
    response
}

fn mime(file: &Path) -> &'static str {
    match file
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
    {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "json" | "map" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
