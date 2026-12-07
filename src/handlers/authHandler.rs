use crate::models::user::{AuthPayload, User};
use crate::utils::{hash, jwtUtils};
use axum::extract::{Json, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::{Router, routing::{get, post}};
use std::sync::Arc;
use tokio::sync::RwLock;

pub type UserDb = Arc<RwLock<Vec<User>>>;

pub fn authHandler() -> Router {
    let user_db: UserDb = Arc::new(RwLock::new(Vec::new()));

    Router::new()
        .route("/register", post(registerUser))
        .route("/login", post(loginUser))
        .route("/me", get(currentUser))
        .with_state(user_db)
}

async fn registerUser(
    State(user_db): State<UserDb>,
    Json(payload): Json<AuthPayload>,
) -> impl IntoResponse {
    if payload.name.trim().is_empty() || payload.password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Name and password are required" })),
        );
    }

    let mut users = user_db.write().await;
    if users.iter().any(|u| u.name == payload.name) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "User already exists" })),
        );
    }

    let Some(password_hash) = hash::generateHash(&payload.password) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Failed to hash password" })),
        );
    };

    let role = payload
        .role
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .unwrap_or("user")
        .to_string();

    users.push(User {
        name: payload.name,
        hash: password_hash,
        role,
    });

    (
        StatusCode::CREATED,
        Json(serde_json::json!({ "message": "User registered" })),
    )
}

async fn loginUser(
    State(user_db): State<UserDb>,
    Json(payload): Json<AuthPayload>,
) -> impl IntoResponse {
    let users = user_db.read().await;
    let Some(user) = users.iter().find(|u| u.name == payload.name) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid credentials" })),
        );
    };

    if !hash::verifyHash(&payload.password, &user.hash) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid credentials" })),
        );
    }

    let Some(token) = jwtUtils::encodeJwt(&user.name, &user.role) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Failed to generate token" })),
        );
    };

    (StatusCode::OK, Json(serde_json::json!({ "token": token })))
}

async fn currentUser(headers: HeaderMap) -> impl IntoResponse {
    let token = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    let Some(claims) = token.and_then(jwtUtils::decodeJwt) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Unauthorized" })),
        );
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({ "name": claims.sub, "role": claims.role })),
    )
}
