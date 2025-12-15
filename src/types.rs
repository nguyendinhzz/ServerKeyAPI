use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize, Debug)]
pub struct KeyRequest {
    pub uuid: String,
    pub key: String,
}

#[derive(Serialize, Debug)]
pub struct TokenResponse {
    pub access_token: String,
    pub days: i64,
    pub expires_at: i64,
}

#[derive(Serialize, Debug)]
pub struct ErrorResponse {
    pub error: String,
}

impl KeyRequest {
    pub fn is_empty(&self) -> bool {
        self.uuid.trim().is_empty() || self.key.trim().is_empty()
    }

    pub fn validate(&self) -> Result<(), String> {
        if Uuid::parse_str(&self.uuid.trim()).is_err() {
            return Err("Invalid UUID format".to_string());
        }

        let key = self.key.trim();
        if key.len() != 64 || !key.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Key must be 64 hex characters".to_string());
        }

        Ok(())
    }
}
