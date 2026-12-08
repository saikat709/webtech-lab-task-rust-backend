mod handlers;
mod middlewares;
mod models;
mod repositories;
mod services;
mod utils;

use crate::handlers::{adminHandler, authHandler, oauthHandler, taskHandler};
use crate::middlewares::cors::cors_middleware;
use crate::middlewares::exception_handlers::global_exception_handler;
use crate::models::task::Task;
use crate::models::user::User;
use axum::{
    Extension, Json, Router,
    http::StatusCode,
    middleware,
    response::{Html, IntoResponse},
    routing::get,
};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::RwLock;

pub struct AppDb {
    pub tasks: Vec<Task>,
    pub users: Vec<User>,
    pub revoked_tokens: HashSet<String>,
}

pub type DbState = Arc<RwLock<AppDb>>;

async fn fallback_handler() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "Route not found" })),
    )
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    let shared_db = Arc::new(RwLock::new(AppDb {
        tasks: Vec::new(),
        users: authHandler::seed_users(),
        revoked_tokens: HashSet::new(),
    }));
    let shared_oauth = oauthHandler::create_oauth_state();

    let app = Router::new()
        .route("/", get(|| async { Html(include_str!("./index.html")) }))
        .route(
            "/health",
            get(|| async { (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))) }),
        )
        .nest("/tasks", taskHandler::taskHandler())
        .with_state(shared_db.clone())
        .nest("/auth", authHandler::authHandler(shared_db.clone()))
        .nest("/oauth", oauthHandler::oauthHandler())
        .nest("/admin", adminHandler::adminHandler())
        .fallback(fallback_handler)
        .layer(middleware::from_fn(global_exception_handler))
        .layer(middleware::from_fn(cors_middleware))
        .layer(Extension(shared_db))
        .layer(Extension(shared_oauth));

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    println!("Server running on http://localhost:{port}");

    axum::serve(listener, app).await.unwrap();
}
