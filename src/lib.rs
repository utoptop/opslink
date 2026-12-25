pub mod ai;
pub mod api;
pub mod assets;
pub mod backup;
pub mod config;
pub mod db;
pub mod error;
pub mod monitor;
pub mod security;
pub mod sftp;
pub mod ssh;
pub mod state;

use axum::Router;
use tower_http::trace::TraceLayer;

use crate::state::AppState;

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .merge(api::client_api::oauth::public_routes())
        .nest("/api/v1", api::api_router())
        .fallback(assets::static_handler)
        .layer(axum::middleware::from_fn(security::access::layer))
        // OAuth callback query strings carry short-lived credentials.
        .layer(TraceLayer::new_for_http().make_span_with(|request: &axum::extract::Request| {
            tracing::debug_span!("request", method = %request.method(), path = request.extensions().get::<axum::extract::MatchedPath>().map(|p|p.as_str()).unwrap_or("unmatched"))
        }))
        .with_state(state)
}
