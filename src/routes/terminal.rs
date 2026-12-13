use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Path as AxumPath, State,
    },
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, put},
    Json, Router,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::security::audit_log;
use crate::state::{require_auth, require_ws_auth, AppState};

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/terminal/sessions", get(api_term_list).post(api_term_create))
        .route("/api/terminal/sessions/:id", put(api_term_rename).delete(api_term_close))
        .route("/ws/terminal/:id", get(ws_terminal))
}

async fn api_term_list(State(st): State<Arc<AppState>>, headers: HeaderMap, method: Method) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    Json(serde_json::json!({"sessions": st.term.list()})).into_response()
}

async fn api_term_create(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    match st.term.create(None) {
        Ok(t) => {
            audit_log("terminal_open", &sess.username, &addr.ip().to_string(), &t.id);
            Json(serde_json::json!({"id": t.id, "name": t.name.lock().unwrap().clone()})).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"detail": e}))).into_response(),
    }
}

#[derive(Deserialize)]
struct RenameReq {
    name: String,
}

async fn api_term_rename(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<RenameReq>,
) -> Response {
    if let Err(e) = require_auth(&st, &headers, &method) { return e.into_response(); }
    if st.term.rename(&id, &body.name) {
        Json(serde_json::json!({"ok": true})).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn api_term_close(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let sess = match require_auth(&st, &headers, &method) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    st.term.close(&id);
    audit_log("terminal_close", &sess.username, &addr.ip().to_string(), &id);
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn ws_terminal(
    ws: WebSocketUpgrade,
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if require_ws_auth(&st, &headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(pty_sess) = st.term.get(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    ws.on_upgrade(move |mut socket: WebSocket| async move {
        let (history, mut rx) = pty_sess.subscribe();
        if !history.is_empty() {
            let _ = socket.send(Message::Binary(history)).await;
        }
        loop {
            tokio::select! {
                chunk = rx.recv() => {
                    match chunk {
                        Ok(bytes) => {
                            if socket.send(Message::Binary(bytes)).await.is_err() { break; }
                        }
                        Err(_) => break,
                    }
                }
                msg = socket.recv() => {
                    match msg {
                        Some(Ok(Message::Text(txt))) => {
                            if txt.starts_with("{\"type\":") {
                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                                    if v["type"] == "resize" {
                                        let rows = v["rows"].as_u64().unwrap_or(24) as u16;
                                        let cols = v["cols"].as_u64().unwrap_or(80) as u16;
                                        pty_sess.resize(rows, cols);
                                        continue;
                                    }
                                }
                            }
                            pty_sess.write_bytes(txt.as_bytes());
                        }
                        Some(Ok(Message::Binary(b))) => pty_sess.write_bytes(&b),
                        _ => break,
                    }
                }
            }
        }
    })
}
