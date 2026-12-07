use crate::models::user::{
    ChangePasswordPayload, ForgotPasswordPayload, LoginPayload, RegisterPayload,
    ResetPasswordPayload, User,
};
use crate::utils::{email, hash, jwtUtils};
use axum::extract::{Json, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect};
use axum::{Router, routing::{get, post}};
use oauth_axum::OAuthClient;
use oauth_axum::providers::google::GoogleProvider;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

pub type UserDb = Arc<RwLock<Vec<User>>>;

#[derive(Clone)]
pub struct TokenRecord {
    pub email: String,
    pub expires_at: u64,
}

#[derive(Clone)]
pub struct AuthState {
    pub users: UserDb,
    pub oauth_states: Arc<RwLock<HashMap<String, String>>>,
    pub verification_tokens: Arc<RwLock<HashMap<String, TokenRecord>>>,
    pub reset_tokens: Arc<RwLock<HashMap<String, TokenRecord>>>,
}

#[derive(Deserialize)]
pub struct VerifyEmailQuery {
    pub token: String,
}

#[derive(Deserialize)]
pub struct GoogleCallbackQuery {
    pub code: String,
    pub state: String,
}

#[derive(Deserialize)]
struct GoogleUserInfo {
    email: String,
    name: Option<String>,
    email_verified: Option<bool>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn base_url() -> String {
    std::env::var("APP_BASE_URL").unwrap_or_else(|_| "http://localhost:3456".to_string())
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get("Accept")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("application/json"))
        .unwrap_or(false)
}

fn seed_users() -> Vec<User> {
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
        users: Arc::new(RwLock::new(seed_users())),
        oauth_states: Arc::new(RwLock::new(HashMap::new())),
        verification_tokens: Arc::new(RwLock::new(HashMap::new())),
        reset_tokens: Arc::new(RwLock::new(HashMap::new())),
    };

    Router::new()
        .route("/register", post(registerUser))
        .route("/login", post(loginUser))
        .route("/me", get(currentUser))
        .route("/verify-email", get(verifyEmail))
        .route("/forgot-password", post(forgotPassword))
        .route("/reset-password", post(resetPassword))
        .route("/change-password", post(changePassword))
        .route("/google", get(googleLogin))
        .route("/google/callback", get(googleCallback))
        .with_state(state)
}

async fn registerUser(
    State(state): State<AuthState>,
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

    let mut users = state.users.write().await;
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
    drop(users);

    let token = email::generate_token();
    state.verification_tokens.write().await.insert(
        token.clone(),
        TokenRecord {
            email: user_email.clone(),
            expires_at: now_secs() + 86_400,
        },
    );

    let verify_link = format!("{}/auth/verify-email?token={}", base_url(), token);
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

    let mut users = state.users.write().await;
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
    State(state): State<AuthState>,
    Json(payload): Json<LoginPayload>,
) -> impl IntoResponse {
    let identifier = payload.name.trim();
    let users = state.users.read().await;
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

async fn forgotPassword(
    State(state): State<AuthState>,
    Json(payload): Json<ForgotPasswordPayload>,
) -> impl IntoResponse {
    let user_email = payload.email.trim().to_lowercase();
    if user_email.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Email is required" })),
        );
    }

    let users = state.users.read().await;
    let exists = users.iter().any(|u| u.email == user_email);
    drop(users);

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

    let reset_link = format!("{}/?reset_token={}", base_url(), token);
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

    let mut users = state.users.write().await;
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
    State(state): State<AuthState>,
    headers: HeaderMap,
    Json(payload): Json<ChangePasswordPayload>,
) -> impl IntoResponse {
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

    if payload.new_password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "New password is required" })),
        );
    }

    let mut users = state.users.write().await;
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

fn google_provider() -> Result<oauth_axum::CustomProvider, String> {
    let client_id = std::env::var("GOOGLE_CLIENT_ID")
        .map_err(|_| "GOOGLE_CLIENT_ID is not set".to_string())?;
    let client_secret = std::env::var("GOOGLE_CLIENT_SECRET")
        .map_err(|_| "GOOGLE_CLIENT_SECRET is not set".to_string())?;
    let redirect_url = std::env::var("GOOGLE_REDIRECT_URL")
        .unwrap_or_else(|_| format!("{}/auth/google/callback", base_url()));

    if client_id.trim().is_empty() || client_secret.trim().is_empty() {
        return Err("GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must not be empty".to_string());
    }

    Ok(GoogleProvider::new(client_id, client_secret, redirect_url))
}

async fn googleLogin(State(state): State<AuthState>) -> impl IntoResponse {
    let provider = match google_provider() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("Google OAuth config error: {err}");
            return Redirect::temporary("/?error=Google+OAuth+is+not+configured")
                .into_response();
        }
    };

    let oauth_states = state.oauth_states.clone();
    let result = provider
        .generate_url(
            vec![
                "openid".to_string(),
                "email".to_string(),
                "profile".to_string(),
            ],
            |state_entry| async move {
                oauth_states
                    .write()
                    .await
                    .insert(state_entry.state, state_entry.verifier);
            },
        )
        .await;

    let Some(url) = result.ok().and_then(|c| c.state).and_then(|s| s.url_generated) else {
        return Redirect::temporary("/?error=Failed+to+start+Google+login")
            .into_response();
    };

    Redirect::temporary(&url).into_response()
}

async fn googleCallback(
    State(state): State<AuthState>,
    Query(query): Query<GoogleCallbackQuery>,
) -> impl IntoResponse {
    let provider = match google_provider() {
        Ok(p) => p,
        Err(_) => {
            return Redirect::temporary("/?error=Google+OAuth+is+not+configured")
                .into_response();
        }
    };

    let Some(verifier) = state.oauth_states.write().await.remove(&query.state) else {
        return Redirect::temporary("/?error=Invalid+OAuth+state").into_response();
    };

    let Ok(access_token) = provider.generate_token(query.code, verifier).await else {
        return Redirect::temporary("/?error=Failed+to+exchange+Google+auth+code")
            .into_response();
    };

    let client = reqwest::Client::new();
    let Ok(resp) = client
        .get("https://www.googleapis.com/oauth2/v3/userinfo")
        .bearer_auth(&access_token)
        .send()
        .await
    else {
        return Redirect::temporary("/?error=Failed+to+fetch+Google+profile")
            .into_response();
    };

    let Ok(info) = resp.json::<GoogleUserInfo>().await else {
        return Redirect::temporary("/?error=Invalid+Google+profile+response")
            .into_response();
    };

    if info.email_verified == Some(false) {
        return Redirect::temporary("/?error=Google+email+is+not+verified")
            .into_response();
    }

    let google_email = info.email.trim().to_lowercase();
    let display_name = info
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&google_email)
        .to_string();

    let mut users = state.users.write().await;
    let (user_name, user_role) = if let Some(existing) = users.iter_mut().find(|u| u.email == google_email) {
        existing.verified = true;
        (existing.name.clone(), existing.role.clone())
    } else {
        let role = "user".to_string();
        users.push(User {
            name: display_name.clone(),
            email: google_email,
            hash: String::new(),
            role: role.clone(),
            verified: true,
        });
        (display_name, role)
    };
    drop(users);

    let Some(jwt) = jwtUtils::encodeJwt(&user_name, &user_role) else {
        return Redirect::temporary("/?error=Failed+to+generate+JWT").into_response();
    };

    Redirect::temporary(&format!("/?token={jwt}")).into_response()
}
