use axum::{
    extract::Path as AxumPath,
    http::{header, StatusCode},
    response::{Html, IntoResponse},
    routing::get,
    Router,
};
use std::sync::Arc;

use crate::config::{static_dir, templates_dir};
use crate::state::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(serve_index))
        .route("/filemanager", get(serve_filemanager))
        .route("/static/*path", get(serve_static))
}

async fn serve_index() -> impl IntoResponse {
    match tokio::fs::read_to_string(templates_dir().join("index.html")).await {
        Ok(html) => Html(html).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "index.html tidak ditemukan").into_response(),
    }
}

async fn serve_filemanager() -> impl IntoResponse {
    match tokio::fs::read_to_string(templates_dir().join("filemanager.html")).await {
        Ok(html) => Html(html).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "filemanager.html tidak ditemukan").into_response(),
    }
}

async fn serve_static(AxumPath(path): AxumPath<String>) -> impl IntoResponse {
    if path.contains("..") {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let full = static_dir().join(&path);
    match tokio::fs::read(&full).await {
        Ok(bytes) => {
            let mime = if path.ends_with(".js") {
                "application/javascript; charset=utf-8"
            } else if path.ends_with(".css") {
                "text/css; charset=utf-8"
            } else {
                "application/octet-stream"
            };
            (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CACHE_CONTROL, "no-cache, must-revalidate"),
                ],
                bytes,
            )
                .into_response()
        }
        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}
