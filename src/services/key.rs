use crate::db::DbPool;
use anyhow::{Result, Context};
use argon2::{Argon2, PasswordHash, PasswordVerifier, password_hash::{SaltString, rand_core::OsRng, PasswordHasher}};
use sqlx::Row;

pub struct KeyService;

impl KeyService {
    pub fn hash_key(key: &str) -> Result<String> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        let password_hash = argon2.hash_password(key.as_bytes(), &salt)
            .map_err(|e| anyhow::anyhow!("Failed to hash key: {:?}", e))?;
        Ok(password_hash.to_string())
    }

    pub async fn authenticate_key(
        pool: &DbPool,
        uuid: &str,
        key: &str,
    ) -> Result<i64> {
        let rows = sqlx::query(
            r#"
            SELECT id, key_hash, days 
            FROM api_keys 
            WHERE uuid = ? AND used = 0
            "#
        )
        .bind(uuid)
        .fetch_all(pool)
        .await
        .context("Database error")?;

        if rows.is_empty() {
            anyhow::bail!("Invalid key or key already used");
        }

        let argon2 = Argon2::default();
        let mut matched_key_id: Option<i64> = None;
        let mut matched_days: Option<i64> = None;

        for row in rows {
            let stored_hash: String = row.get("key_hash");
            let parsed_hash = PasswordHash::new(&stored_hash)
                .map_err(|e| anyhow::anyhow!("Invalid hash: {:?}", e))?;
            
            if argon2.verify_password(key.as_bytes(), &parsed_hash).is_ok() {
                matched_key_id = Some(row.get("id"));
                matched_days = Some(row.get("days"));
                break;
            }
        }

        let (key_id, days) = match (matched_key_id, matched_days) {
            (Some(id), Some(d)) => (id, d),
            _ => anyhow::bail!("Invalid key"),
        };

        // Mark key as used - atomic operation
        let result = sqlx::query("UPDATE api_keys SET used = 1 WHERE id = ? AND used = 0")
            .bind(key_id)
            .execute(pool)
            .await
            .context("Failed to mark key as used")?;

        if result.rows_affected() == 0 {
            anyhow::bail!("Key was already used");
        }

        Ok(days)
    }

    pub async fn generate_key_use_one_only(
        pool: &DbPool,
        uuid: &str,
        days: i64,
    ) -> Result<String> {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let key_bytes: [u8; 32] = rng.gen();
        let key = hex::encode(key_bytes);

        let key_hash = Self::hash_key(&key)?;

        sqlx::query(
            r#"
            INSERT INTO api_keys (key_hash, uuid, days, used)
            VALUES (?, ?, ?, 0)
            "#
        )
        .bind(&key_hash)
        .bind(uuid)
        .bind(days)
        .execute(pool)
        .await
        .context("Failed to store key")?;

        Ok(key)
    }
}
