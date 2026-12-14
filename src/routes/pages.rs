use axum::{
    body::Bytes,
    extract::Path as AxumPath,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use flate2::{write::GzEncoder, Compression};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::config::{static_dir, templates_dir};
use crate::state::AppState;

struct CachedAsset {
    raw: Bytes,
    gzip: Bytes,
    brotli: Bytes,
    etag: String,
    mime: &'static str,
    cache_control: &'static str,
    mtime: SystemTime,
    checked_at: Instant,
}

static ASSET_CACHE: OnceLock<RwLock<HashMap<String, Arc<CachedAsset>>>> = OnceLock::new();

fn cache_map() -> &'static RwLock<HashMap<String, Arc<CachedAsset>>> {
    ASSET_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(serve_index))
        .route("/filemanager", get(serve_filemanager))
        .route("/static/*path", get(serve_static))
}

fn load_cached_asset(
    key: &str,
    full_path: PathBuf,
    mime: &'static str,
    cache_control: &'static str,
) -> Option<Arc<CachedAsset>> {
    let now = Instant::now();
    // Fast path: pure RAM read lock, zero syscalls for 5 seconds
    if let Ok(guard) = cache_map().read() {
        if let Some(entry) = guard.get(key) {
            if now.duration_since(entry.checked_at) < Duration::from_secs(5) {
                return Some(Arc::clone(entry));
            }
            if let Ok(meta) = std::fs::metadata(&full_path) {
                if let Ok(mt) = meta.modified() {
                    if mt == entry.mtime {
                        return Some(Arc::clone(entry));
                    }
                }
            }
        }
    }

    // Slow path (cold start or file changed on disk): read once, pre-compress gzip, compute ETag
    let bytes = std::fs::read(&full_path).ok()?;
    let mtime = std::fs::metadata(&full_path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let etag = format!(
        "W/\"{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\"",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]
    );

    let mut enc = GzEncoder::new(Vec::with_capacity(bytes.len() / 4), Compression::default());
    let _ = enc.write_all(&bytes);
    let gz_bytes = enc.finish().unwrap_or_default();

    let mut br_buf = Vec::with_capacity(bytes.len() / 5);
    {
        let mut br_enc = brotli::CompressorWriter::new(&mut br_buf, 4096, 5, 22);
        let _ = br_enc.write_all(&bytes);
    }

    let asset = Arc::new(CachedAsset {
        raw: Bytes::from(bytes),
        gzip: Bytes::from(gz_bytes),
        brotli: Bytes::from(br_buf),
        etag,
        mime,
        cache_control,
        mtime,
        checked_at: now,
    });

    if let Ok(mut guard) = cache_map().write() {
        guard.insert(key.to_string(), Arc::clone(&asset));
    }
    Some(asset)
}

fn build_asset_response(headers: &HeaderMap, asset: Arc<CachedAsset>) -> Response {
    // Support 304 Not Modified via ETag
    if let Some(inm) = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        if inm.trim() == asset.etag {
            let mut res = StatusCode::NOT_MODIFIED.into_response();
            let h = res.headers_mut();
            if let Ok(et) = HeaderValue::from_str(&asset.etag) {
                h.insert(header::ETAG, et);
            }
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static(asset.cache_control));
            h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            return res;
        }
    }

    let ae = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let use_br = ae.contains("br") && !asset.brotli.is_empty() && asset.brotli.len() < asset.raw.len();
    let use_gzip = !use_br && ae.contains("gzip") && !asset.gzip.is_empty() && asset.gzip.len() < asset.raw.len();
    let body = if use_br {
        asset.brotli.clone()
    } else if use_gzip {
        asset.gzip.clone()
    } else {
        asset.raw.clone()
    };

    let mut res = (StatusCode::OK, body).into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(asset.mime));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(asset.cache_control));
    h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    if let Ok(et) = HeaderValue::from_str(&asset.etag) {
        h.insert(header::ETAG, et);
    }
    if use_br {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("br"));
    } else if use_gzip {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    res
}

async fn serve_index(headers: HeaderMap) -> Response {
    match load_cached_asset(
        "tpl:index.html",
        templates_dir().join("index.html"),
        "text/html; charset=utf-8",
        "no-cache, must-revalidate",
    ) {
        Some(a) => build_asset_response(&headers, a),
        None => (StatusCode::NOT_FOUND, "index.html tidak ditemukan").into_response(),
    }
}

async fn serve_filemanager(headers: HeaderMap) -> Response {
    match load_cached_asset(
        "tpl:filemanager.html",
        templates_dir().join("filemanager.html"),
        "text/html; charset=utf-8",
        "no-cache, must-revalidate",
    ) {
        Some(a) => build_asset_response(&headers, a),
        None => (StatusCode::NOT_FOUND, "filemanager.html tidak ditemukan").into_response(),
    }
}

async fn serve_static(headers: HeaderMap, AxumPath(path): AxumPath<String>) -> Response {
    if path.contains("..") || path.starts_with('/') {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let mime = if path.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else {
        "application/octet-stream"
    };
    let full = static_dir().join(&path);
    match load_cached_asset(&format!("static:{}", path), full, mime, "public, max-age=3600, must-revalidate") {
        Some(a) => build_asset_response(&headers, a),
        None => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}
