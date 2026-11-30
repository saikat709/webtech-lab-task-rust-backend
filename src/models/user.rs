use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub hash: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthPayload {
    pub name: String,
    pub password: String,
}
