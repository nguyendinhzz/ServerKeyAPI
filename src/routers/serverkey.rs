async fn create_app()->Router{
    Router::new()
        .route("/",get(get_app))
        .route("/keySign",post(sign_key))
        .route("/getScript",post(get_script))
}