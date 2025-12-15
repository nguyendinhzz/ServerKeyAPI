use std::env;
use std::sync::Arc;
use anyhow::Result;
use tokio::net::TcpListener;
use clap::{Parser, Subcommand};

mod db;
mod types;
mod controllers;
mod routers;
mod middleware;
mod services;

use db::create_pool;
use services::token::TokenService;
use services::key::KeyService;
use routers::serverkey::create_app;

#[derive(Parser)]
#[command(name = "ServerKeyAPI")]
#[command(about = "Server Key API with JWT authentication", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new API key for a UUID
    GenerateKey {
        /// UUID to generate key for
        #[arg(short, long)]
        uuid: String,

        /// Days the key is valid for
        #[arg(short, long)]
        days: i64,
    },

    /// Revoke a JWT token
    RevokeToken {
        /// JWT token to revoke
        #[arg(short, long)]
        token: String,
    },

    /// Start the server (default)
    #[command(about = "Start the server")]
    Server,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    dotenvy::dotenv().ok();

    let database_url = env::var("DATABASE_URL")
        .unwrap_or_else(|_| "sqlite:./serverkey.db".to_string());

    let pool = create_pool(&database_url)
        .await
        .expect("Failed to create database pool");

    db::init_db(&pool)
        .await
        .expect("Failed to initialize database");

    let cli = Cli::parse();
    let jwt_secret = env::var("JWT_SECRET")
        .unwrap_or_else(|_| "secret".to_string());
    let token_service = Arc::new(TokenService::new(&jwt_secret));

    match cli.command {
        Some(Commands::GenerateKey { uuid, days }) => {
            generate_key(&pool, &uuid, days).await?;
        }
        Some(Commands::RevokeToken { token }) => {
            revoke_token_cmd(&token_service, &pool, &token).await?;
        }
        Some(Commands::Server) | None => {
            start_server(pool, token_service).await?;
        }
    }

    Ok(())
}

async fn generate_key(pool: &db::DbPool, uuid: &str, days: i64) -> Result<()> {
    tracing::info!("Generating API key for UUID: {}, days: {}", uuid, days);

    let key = KeyService::generate_key_use_one_only(pool, uuid, days).await?;

    println!("=== API Key Generated ===");
    println!("UUID: {}", uuid);
    println!("Days: {}", days);
    println!("Key: {}", key);
    println!("========================");

    Ok(())
}

async fn revoke_token_cmd(token_service: &Arc<TokenService>, pool: &db::DbPool, token: &str) -> Result<()> {
    tracing::info!("Revoking token");

    token_service.revoke_token(token, pool).await?;

    println!("=== Token Revoked ===");
    println!("Token has been successfully revoked");
    println!("====================");

    Ok(())
}

async fn start_server(pool: db::DbPool, token_service: Arc<TokenService>) -> Result<()> {
    tracing::info!("Starting ServerKeyAPI");

    let port = env::var("PORT").unwrap_or_else(|_| "3000".to_string());

    let app = create_app(pool, token_service);

    let listener = TcpListener::bind(format!("0.0.0.0:{}", port))
        .await
        .expect("Failed to bind to address");

    tracing::info!("Server listening on 0.0.0.0:{}", port);
    
    axum::serve(listener, app.into_make_service()).await?;

    Ok(())
}