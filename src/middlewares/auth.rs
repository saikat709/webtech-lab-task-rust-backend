use crate::DbState;
use crate::handlers::oauthHandler::{self, OAuthServerState};
use crate::utils::jwtUtils::{self, Claims};
use axum::{
    Json,
    extract::Request,
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

pub async fn resolve_bearer_claims(
    headers: &HeaderMap,
    oauth: Option<&OAuthServerState>,
    db: Option<&DbState>,
) -> Option<Claims> {
    let token = extract_bearer_token(headers)?;

    if let Some(app_db) = db {
        if app_db.read().await.revoked_tokens.contains(token) {
            return None;
        }
    }

    if let Some(claims) = jwtUtils::decodeJwt(token) {
        return Some(claims);
    }

    if let (Some(oauth_state), Some(app_db)) = (oauth, db) {
        return oauthHandler::validate_oauth_token(oauth_state, app_db, token).await;
    }

    None
}

pub async fn auth_middleware(mut req: Request, next: Next) -> Response {
    let oauth = req.extensions().get::<OAuthServerState>().cloned();
    let db = req.extensions().get::<DbState>().cloned();

    let Some(claims) =
        resolve_bearer_claims(req.headers(), oauth.as_ref(), db.as_ref()).await
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Unauthorized" })),
        )
            .into_response();
    };

    req.extensions_mut().insert(claims);
    next.run(req).await
}

pub async fn admin_middleware(mut req: Request, next: Next) -> Response {
    let oauth = req.extensions().get::<OAuthServerState>().cloned();
    let db = req.extensions().get::<DbState>().cloned();

    let Some(claims) =
        resolve_bearer_claims(req.headers(), oauth.as_ref(), db.as_ref()).await
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Unauthorized" })),
        )
            .into_response();
    };

    if claims.role != "admin" {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Forbidden: admin role required" })),
        )
            .into_response();
    }

    req.extensions_mut().insert(claims);
    next.run(req).await
}
