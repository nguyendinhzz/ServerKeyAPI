use axum::{
    extract::{Request},
    http::StatusCode,
    middleware::Next,
    response::Response,
};
use crate::controllers::serverkey::AppState;

pub async fn auth_middleware(
    axum::extract::State(state): axum::extract::State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    // Extract token from Authorization header
    let headers = request.headers().clone();
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;

    // Check if it starts with "Bearer "
    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or(StatusCode::UNAUTHORIZED)?;

    // Validate token
    match state.token_service.validate_token(token, &state.pool).await {
        Ok(claims) => {
            // Store claims in request extensions for use in handlers
            let arc_claims = std::sync::Arc::new(claims);
            request.extensions_mut().insert(arc_claims.clone());
            Ok(next.run(request).await)
        }
        Err(e) => {
            tracing::warn!("Token validation failed: {}", e);
            Err(StatusCode::UNAUTHORIZED)
        }
    }
}
