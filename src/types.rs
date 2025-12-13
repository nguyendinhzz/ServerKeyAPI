use serde::{Deserialize, Serialize};

#[derive(Deserialize, Debug)]
pub struct KeyRequest {
    pub uuid: String,
    pub key: String,
}

#[derive(Serialize, Debug)]
pub struct TokenResponse {
    pub access_token: String,
    pub days: i64,
}
