pub mod auth;
pub mod cicd;
pub mod domains;
pub mod files;
pub mod gsc;
pub mod hosting;
pub mod mail_ftp;
pub mod pages;
pub mod runtimes;
pub mod system;
pub mod terminal;

use axum::{extract::DefaultBodyLimit, middleware, Router};
use std::sync::Arc;

use crate::state::{rate_limit_middleware, security_headers_middleware, AppState};

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .merge(pages::router())
        .merge(auth::router())
        .merge(cicd::router())
        .merge(system::router())
        .merge(terminal::router())
        .merge(files::router())
        .merge(domains::router())
        .merge(gsc::router())
        .merge(hosting::router())
        .merge(mail_ftp::router())
        .merge(runtimes::router())
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit_middleware))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}
