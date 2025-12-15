use axum::{http::StatusCode, response::IntoResponse};
use std::sync::Arc;
use crate::types::{KeyRequest, TokenResponse, ErrorResponse};
use crate::services::{token::TokenService, key::KeyService};
use crate::db::DbPool;

#[derive(Clone)]
pub struct AppState {
    pub pool: DbPool,
    pub token_service: Arc<TokenService>,
}

pub async fn get_app() -> impl IntoResponse {
    (StatusCode::OK, "Server is running")
}

pub async fn sign_key(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Json(req): axum::extract::Json<KeyRequest>,
) -> axum::response::Response {
    // Validate request
    if req.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            axum::response::Json(ErrorResponse {
                error: "UUID and key are required".to_string(),
            }),
        )
        .into_response();
    }

    // Validate format
    if let Err(e) = req.validate() {
        return (
            StatusCode::BAD_REQUEST,
            axum::response::Json(ErrorResponse {
                error: e,
            }),
        )
        .into_response();
    }

    // Authenticate key and get days
    let days = match KeyService::authenticate_key(&state.pool, &req.uuid, &req.key).await {
        Ok(days) => days,
        Err(_) => {
            return (
                StatusCode::UNAUTHORIZED,
                axum::response::Json(ErrorResponse {
                    error: "Invalid key or key already used".to_string(),
                }),
            )
            .into_response();
        }
    };

    // Generate access token
    let (access_token, expires_at) = match state
        .token_service
        .generate_token(req.uuid.clone(), days)
        .await
    {
        Ok(result) => result,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::response::Json(ErrorResponse {
                    error: "Failed to generate token".to_string(),
                }),
            )
            .into_response();
        }
    };

    (
        StatusCode::OK,
        axum::response::Json(TokenResponse {
            access_token,
            days,
            expires_at,
        }),
    )
    .into_response()
}

pub async fn get_script(
    axum::extract::Extension(claims): axum::extract::Extension<Arc<crate::services::token::Claims>>,
) -> impl IntoResponse {
    // For now, we just return a static script with the UUID for validation
    let payload = format!("uuid: {} - script: 120##77X012901290", claims.sub);
    (StatusCode::OK, payload)
}
