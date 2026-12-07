use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub hash: String,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthPayload {
    pub name: String,
    pub password: String,
    pub role: Option<String>,
}
