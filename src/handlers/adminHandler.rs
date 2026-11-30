use crate::services::taskService;
use crate::DbState;
use axum::extract::Json;
use axum::{Router, routing::{
    get, patch
}};
use axum::http::StatusCode;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use crate::models::task::CreateTaskPayload;
use serde_json;

use crate:middlewares:auth;

pub adminHandler() -> Router<DbState> {
    Router::new()
        .route("/", get(getAllTasksHandler).post(createTaskHandler))
        .route("/hello", get(admin_hello))
        .layer(auth::admin_middleware)
}

async fn admin_hello() -> impl IntoResponse {
    Json(serde_json::json!({ "message": "Hello, Admin!" }))
}