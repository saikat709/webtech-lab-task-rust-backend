use crate::middlewares::auth;
use axum::response::IntoResponse;
use axum::{Json, Router, middleware, routing::get};

pub fn adminHandler() -> Router {
    Router::new()
        .route("/hello", get(admin_hello))
        .layer(middleware::from_fn(auth::admin_middleware))
}

async fn admin_hello() -> impl IntoResponse {
    Json(serde_json::json!({ "message": "Hello, Admin!" }))
}
