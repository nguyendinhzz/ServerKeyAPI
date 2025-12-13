use std::{env};


#[tokio::main]
async fn main(){
    println!("Starting BE");
    dotenvy::dotenv().ok();
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{}",env::var("PORT").unwrap_or_else(|_|"3000".to_string()))).await.unwrap();
    let app=create_app().await;
    axum::serve(listener,app).await.unwrap();
}