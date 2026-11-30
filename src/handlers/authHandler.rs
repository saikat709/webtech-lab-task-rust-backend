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


pub authHandler() -> Router<DbState> {
    Router::new()
        .route("/login", get(getAllTasksHandler).post(createTaskHandler))
        .route("/register", patch(updateTaskHandler).delete(deleteTaskHandler))
}

async fn loginUser(State(shared_db): State<DbState>) -> impl IntoResponse {
    let tasks = taskService::getAllTasks(&shared_db).await;
    (StatusCode::OK, Json(tasks))
}