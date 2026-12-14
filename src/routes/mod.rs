pub mod auth;
pub mod domains;
pub mod files;
pub mod hosting;
pub mod mail_ftp;
pub mod pages;
pub mod runtimes;
pub mod system;
pub mod terminal;

use axum::{middleware, Router};
use std::sync::Arc;

use crate::state::{security_headers_middleware, AppState};

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .merge(pages::router())
        .merge(auth::router())
        .merge(system::router())
        .merge(terminal::router())
        .merge(files::router())
        .merge(domains::router())
        .merge(hosting::router())
        .merge(mail_ftp::router())
        .merge(runtimes::router())
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}
