use bcrypt::{DEFAULT_COST, hash, verify};

pub fn generateHash(password: &str) -> Option<String> {
    hash(password, DEFAULT_COST).ok()
}

pub fn verifyHash(password: &str, hashed: &str) -> bool {
    verify(password, hashed).unwrap_or(false)
}
