use sqlx::{sqlite::SqlitePoolOptions, Pool, Sqlite};
use anyhow::Result;
use std::time::Duration;

pub type DbPool = Pool<Sqlite>;

pub async fn create_pool(database_url: &str) -> Result<DbPool> {
    let pool = SqlitePoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(30))
        .connect(database_url)
        .await?;
    
    Ok(pool)
}

pub async fn init_db(pool: &DbPool) -> Result<()> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_hash TEXT NOT NULL UNIQUE,
            uuid TEXT NOT NULL,
            days INTEGER NOT NULL CHECK(days > 0),
            used BOOLEAN NOT NULL DEFAULT 0,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS revoked_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            jti TEXT NOT NULL UNIQUE,
            uuid TEXT,
            revoked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE INDEX IF NOT EXISTS idx_api_keys_uuid ON api_keys(uuid);
        CREATE INDEX IF NOT EXISTS idx_api_keys_used ON api_keys(used);
        CREATE INDEX IF NOT EXISTS idx_revoked_tokens_jti ON revoked_tokens(jti);
        "#,
    )
    .execute(pool)
    .await?;

    Ok(())
}

pub async fn revoke_jti(pool: &DbPool, jti: &str, uuid: Option<&str>) -> Result<()> {
    sqlx::query("INSERT OR IGNORE INTO revoked_tokens (jti, uuid) VALUES (?, ?)")
        .bind(jti)
        .bind(uuid)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn is_jti_revoked(pool: &DbPool, jti: &str) -> Result<bool> {
    let result = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM revoked_tokens WHERE jti = ?"
    )
    .bind(jti)
    .fetch_one(pool)
    .await?;
    
    Ok(result > 0)
}
