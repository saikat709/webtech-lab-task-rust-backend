mod handlers;
mod middlewares;
mod models;
mod repositories;
mod services;
mod utils;

use crate::handlers::{adminHandler, authHandler, taskHandler};
use crate::middlewares::cors::cors_middleware;
use crate::middlewares::exception_handlers::global_exception_handler;
use crate::models::task::Task;
use axum::{
    Json, Router,
    http::StatusCode,
    middleware,
    response::{Html, IntoResponse},
    routing::get,
};
use std::sync::Arc;
use tokio::sync::RwLock;

pub type DbState = Arc<RwLock<Vec<Task>>>;

async fn fallback_handler() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "Route not found" })),
    )
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    let shared_db = Arc::new(RwLock::new(Vec::new()));

    let app = Router::new()
        .route("/", get(|| async { Html(include_str!("../index.html")) }))
        .route(
            "/health",
            get(|| async { (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))) }),
        )
        .nest("/tasks", taskHandler::taskHandler())
        .with_state(shared_db)
        .nest("/auth", authHandler::authHandler())
        .nest("/admin", adminHandler::adminHandler())
        .fallback(fallback_handler)
        .layer(middleware::from_fn(global_exception_handler))
        .layer(middleware::from_fn(cors_middleware));

    let port = 3000; // 3456;
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    println!("Server running on http://localhost:{port}");

    axum::serve(listener, app).await.unwrap();
}
