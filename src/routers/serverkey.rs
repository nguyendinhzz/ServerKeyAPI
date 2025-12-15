use axum::{Router, routing::{get, post}};
use crate::controllers::serverkey::{get_app, sign_key, get_script, AppState};
use crate::middleware::serverkey::auth_middleware;
use crate::services::token::TokenService;
use crate::db::DbPool;
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use std::time::Duration;

pub fn create_app(pool: DbPool, token_service: Arc<TokenService>) -> Router {
    let app_state = AppState {
        pool,
        token_service,
    };

    // clone app_state for middleware because `with_state` will move app_state below
    let auth_app_state = app_state.clone();

    Router::new()
        .route("/", get(get_app))
        .route("/keySign", post(sign_key))
        .route(
            "/getScript",
            post(get_script).layer(axum::middleware::from_fn_with_state(
                auth_app_state,
                auth_middleware,
            )),
        )
        .layer(
            CorsLayer::new()
                .allow_origin(tower_http::cors::Any)
                .allow_methods([axum::http::Method::GET, axum::http::Method::POST])
                .allow_headers([axum::http::header::CONTENT_TYPE])
                .max_age(Duration::from_secs(3600)),
        )
        .with_state(app_state)
}
