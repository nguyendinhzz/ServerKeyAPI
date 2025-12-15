use crate::db::DbPool;
use anyhow::{Result, Context};
use jsonwebtoken::{encode, decode, Header, EncodingKey, DecodingKey, Validation, Algorithm};
use serde::{Deserialize, Serialize};
use chrono::{Utc, Duration};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String, // UUID
    pub exp: i64,    // Expiration time
    pub iat: i64,    // Issued at
    pub jti: String, // JWT ID for revocation
}

pub struct TokenService {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

impl TokenService {
    pub fn new(secret: &str) -> Self {
        Self {
            encoding_key: EncodingKey::from_secret(secret.as_ref()),
            decoding_key: DecodingKey::from_secret(secret.as_ref()),
        }
    }

    pub async fn generate_token(&self, uuid: String, days: i64) -> Result<(String, i64)> {
        let now = Utc::now();
        let exp = now + Duration::days(days);
        let jti = Uuid::new_v4().to_string();

        let claims = Claims {
            sub: uuid.clone(),
            exp: exp.timestamp(),
            iat: now.timestamp(),
            jti: jti.clone(),
        };

        let token = encode(&Header::default(), &claims, &self.encoding_key)
            .context("Failed to encode JWT token")?;

        Ok((token, exp.timestamp()))
    }

    pub async fn validate_token(&self, token: &str, pool: &DbPool) -> Result<Claims> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;

        let token_data = decode::<Claims>(token, &self.decoding_key, &validation)
            .context("Invalid or expired token")?;

        let claims = token_data.claims;

        // Check if token is revoked
        let is_revoked = crate::db::is_jti_revoked(pool, &claims.jti)
            .await
            .context("Failed to check token revocation")?;

        if is_revoked {
            anyhow::bail!("Token has been revoked");
        }

        Ok(claims)
    }

    pub async fn revoke_token(&self, token: &str, pool: &DbPool) -> Result<()> {
        let claims = self.validate_token(token, pool).await?;
        crate::db::revoke_jti(pool, &claims.jti, Some(&claims.sub))
            .await
            .context("Failed to revoke token")
    }
}
