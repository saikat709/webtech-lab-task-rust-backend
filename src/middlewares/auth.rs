use crate::utils::jwtUtils;
use axum::{
    Json,
    extract::Request,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};

fn extract_bearer_token(req: &Request) -> Option<&str> {
    req.headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

pub async fn auth_middleware(mut req: Request, next: Next) -> Response {
    let Some(claims) = extract_bearer_token(&req).and_then(jwtUtils::decodeJwt) else {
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
    let Some(claims) = extract_bearer_token(&req).and_then(jwtUtils::decodeJwt) else {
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
