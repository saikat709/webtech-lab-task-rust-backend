use crate::DbState;
use crate::handlers::oauthHandler::{self, OAuthServerState};
use crate::middlewares::auth::{extract_bearer_token, resolve_bearer_claims};
use crate::models::user::{
    ChangePasswordPayload, ForgotPasswordPayload, LoginPayload, RegisterPayload,
    ResetPasswordPayload, User,
};
use crate::utils::{email, hash, jwtUtils};
use axum::extract::{Extension, Json, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect};
use axum::{Router, routing::{get, post}};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct TokenRecord {
    pub email: String,
    pub expires_at: u64,
}

#[derive(Clone)]
pub struct AuthState {
    pub verification_tokens: Arc<RwLock<HashMap<String, TokenRecord>>>,
    pub reset_tokens: Arc<RwLock<HashMap<String, TokenRecord>>>,
}

#[derive(Deserialize)]
pub struct VerifyEmailQuery {
    pub token: String,
}

#[derive(Deserialize, Default)]
pub struct LogoutPayload {
    pub refresh_token: Option<String>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn base_url_from_headers(headers: &HeaderMap) -> String {
    if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok()).filter(|s| !s.is_empty()) {
        let scheme = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .unwrap_or("http");
        return format!("{scheme}://{host}");
    }
    std::env::var("APP_BASE_URL").unwrap_or_else(|_| "http://localhost:3000".to_string())
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get("Accept")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("application/json"))
        .unwrap_or(false)
}

pub fn seed_users() -> Vec<User> {
    let user_hash = hash::generateHash("user123").unwrap_or_default();
    let admin_hash = hash::generateHash("admin123").unwrap_or_default();

    vec![
        User {
            name: "user".to_string(),
            email: "user@example.com".to_string(),
            hash: user_hash,
            role: "user".to_string(),
            verified: true,
        },
        User {
            name: "admin".to_string(),
            email: "admin@example.com".to_string(),
            hash: admin_hash,
            role: "admin".to_string(),
            verified: true,
        },
    ]
}

pub fn authHandler() -> Router {
    let state = AuthState {
        verification_tokens: Arc::new(RwLock::new(HashMap::new())),
        reset_tokens: Arc::new(RwLock::new(HashMap::new())),
    };

    Router::new()
        .route("/register", post(registerUser))
        .route("/login", post(loginUser))
        .route("/logout", post(logoutUser))
        .route("/me", get(currentUser))
        .route("/verify-email", get(verifyEmail))
        .route("/forgot-password", post(forgotPassword))
        .route("/reset-password", post(resetPassword))
        .route("/change-password", post(changePassword))
        .with_state(state)
}

async fn registerUser(
    State(state): State<AuthState>,
    Extension(db): Extension<DbState>,
    headers: HeaderMap,
    Json(payload): Json<RegisterPayload>,
) -> impl IntoResponse {
    let name = payload.name.trim().to_string();
    let user_email = payload.email.trim().to_lowercase();

    if name.is_empty() || user_email.is_empty() || payload.password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Name, email, and password are required" })),
        );
    }

    let mut db_guard = db.write().await;
    let users = &mut db_guard.users;
    if users.iter().any(|u| u.name == name || u.email == user_email) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "User with this name or email already exists" })),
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
        name,
        email: user_email.clone(),
        hash: password_hash,
        role,
        verified: false,
    });
    drop(db_guard);

    let token = email::generate_token();
    state.verification_tokens.write().await.insert(
        token.clone(),
        TokenRecord {
            email: user_email.clone(),
            expires_at: now_secs() + 86_400,
        },
    );

    let verify_link = format!(
        "{}/auth/verify-email?token={}",
        base_url_from_headers(&headers),
        token
    );
    let body = format!(
        "Welcome to TaskManager!\n\nPlease verify your email by clicking the link below:\n{}\n\nThis link expires in 24 hours.",
        verify_link
    );

    match email::send_email(&user_email, "Verify your TaskManager account", &body).await {
        Ok(()) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "message": "User registered. Verification link sent to your email.",
                "email_sent": true
            })),
        ),
        Err(err) => {
            eprintln!("Verification link for {user_email}: {verify_link} (SMTP error: {err})");
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "message": "User registered, but verification email could not be sent.",
                    "email_sent": false,
                    "warning": err
                })),
            )
        }
    }
}

async fn verifyEmail(
    State(state): State<AuthState>,
    Extension(db): Extension<DbState>,
    headers: HeaderMap,
    Query(query): Query<VerifyEmailQuery>,
) -> impl IntoResponse {
    let record = state.verification_tokens.write().await.remove(&query.token);

    let Some(record) = record else {
        if wants_json(&headers) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Invalid or expired verification token" })),
            )
                .into_response();
        }
        return Redirect::temporary("/?error=Invalid+or+expired+verification+token")
            .into_response();
    };

    if now_secs() > record.expires_at {
        if wants_json(&headers) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "Verification token has expired" })),
            )
                .into_response();
        }
        return Redirect::temporary("/?error=Verification+token+has+expired")
            .into_response();
    }

    let mut db_guard = db.write().await;
    let users = &mut db_guard.users;
    let Some(user) = users.iter_mut().find(|u| u.email == record.email) else {
        if wants_json(&headers) {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "User not found" })),
            )
                .into_response();
        }
        return Redirect::temporary("/?error=User+not+found").into_response();
    };

    user.verified = true;

    if wants_json(&headers) {
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "message": "Email verified successfully" })),
        )
            .into_response();
    }

    Redirect::temporary("/?verified=true").into_response()
}

async fn loginUser(
    Extension(db): Extension<DbState>,
    Json(payload): Json<LoginPayload>,
) -> impl IntoResponse {
    let identifier = payload.name.trim();
    let db_guard = db.read().await;
    let users = &db_guard.users;
    let Some(user) = users
        .iter()
        .find(|u| u.name == identifier || u.email.eq_ignore_ascii_case(identifier))
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid credentials" })),
        );
    };

    if user.hash.is_empty() || !hash::verifyHash(&payload.password, &user.hash) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid credentials" })),
        );
    }

    if !user.verified {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Email not verified. Please check your inbox." })),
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

async fn logoutUser(
    Extension(db): Extension<DbState>,
    Extension(oauth): Extension<OAuthServerState>,
    headers: HeaderMap,
    payload: Option<Json<LogoutPayload>>,
) -> impl IntoResponse {
    let access_token = extract_bearer_token(&headers).map(str::to_string);
    let refresh_token = payload.and_then(|Json(p)| p.refresh_token);

    if let Some(ref tok) = access_token {
        db.write().await.revoked_tokens.insert(tok.clone());
    }

    oauthHandler::revoke_oauth_tokens(
        &oauth,
        access_token.as_deref(),
        refresh_token.as_deref(),
    )
    .await;

    (
        StatusCode::OK,
        Json(serde_json::json!({ "message": "Logged out successfully" })),
    )
}

async fn currentUser(
    Extension(db): Extension<DbState>,
    Extension(oauth): Extension<OAuthServerState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(claims) =
        resolve_bearer_claims(&headers, Some(&oauth), Some(&db)).await
    else {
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

async fn forgotPassword(
    State(state): State<AuthState>,
    Extension(db): Extension<DbState>,
    headers: HeaderMap,
    Json(payload): Json<ForgotPasswordPayload>,
) -> impl IntoResponse {
    let user_email = payload.email.trim().to_lowercase();
    if user_email.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Email is required" })),
        );
    }

    let db_guard = db.read().await;
    let users = &db_guard.users;
    let exists = users.iter().any(|u| u.email == user_email);
    drop(db_guard);

    if !exists {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "No account found with that email" })),
        );
    }

    let token = email::generate_token();
    state.reset_tokens.write().await.insert(
        token.clone(),
        TokenRecord {
            email: user_email.clone(),
            expires_at: now_secs() + 900,
        },
    );

    let reset_link = format!("{}/?reset_token={}", base_url_from_headers(&headers), token);
    let body = format!(
        "TaskManager Password Reset\n\nClick the link below to reset your password:\n{}\n\nOr use this reset token: {}\n\nThis token expires in 15 minutes.",
        reset_link, token
    );

    match email::send_email(&user_email, "Reset your TaskManager password", &body).await {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "message": "Password reset link sent to your email." })),
        ),
        Err(err) => {
            eprintln!("Password reset link for {user_email}: {reset_link} (SMTP error: {err})");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("Failed to send reset email: {err}") })),
            )
        }
    }
}

async fn resetPassword(
    State(state): State<AuthState>,
    Extension(db): Extension<DbState>,
    Json(payload): Json<ResetPasswordPayload>,
) -> impl IntoResponse {
    if payload.token.trim().is_empty() || payload.new_password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Token and new password are required" })),
        );
    }

    let Some(record) = state.reset_tokens.write().await.remove(payload.token.trim()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid or expired reset token" })),
        );
    };

    if now_secs() > record.expires_at {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Reset token has expired" })),
        );
    }

    let Some(new_hash) = hash::generateHash(&payload.new_password) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Failed to hash password" })),
        );
    };

    let mut db_guard = db.write().await;
    let users = &mut db_guard.users;
    let Some(user) = users.iter_mut().find(|u| u.email == record.email) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "User not found" })),
        );
    };

    user.hash = new_hash;

    (
        StatusCode::OK,
        Json(serde_json::json!({ "message": "Password reset successfully" })),
    )
}

async fn changePassword(
    Extension(db): Extension<DbState>,
    Extension(oauth): Extension<OAuthServerState>,
    headers: HeaderMap,
    Json(payload): Json<ChangePasswordPayload>,
) -> impl IntoResponse {
    let Some(claims) =
        resolve_bearer_claims(&headers, Some(&oauth), Some(&db)).await
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Unauthorized" })),
        );
    };

    if payload.new_password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "New password is required" })),
        );
    }

    let mut db_guard = db.write().await;
    let users = &mut db_guard.users;
    let Some(user) = users.iter_mut().find(|u| u.name == claims.sub) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "User not found" })),
        );
    };

    if !user.hash.is_empty() {
        let current = payload.current_password.as_deref().unwrap_or("");
        if !hash::verifyHash(current, &user.hash) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Current password is incorrect" })),
            );
        }
    }

    let Some(new_hash) = hash::generateHash(&payload.new_password) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Failed to hash password" })),
        );
    };

    user.hash = new_hash;

    (
        StatusCode::OK,
        Json(serde_json::json!({ "message": "Password changed successfully" })),
    )
}
