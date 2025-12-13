use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::{get, post}};

async fn get_app()->impl IntoResponse{
    return (StatusCode::OK,"Port running")
}

async fn sign_key(Json(req):Json<KeyRequest>)->impl IntoResponse{
    if req.is_empty() {
        return (StatusCode::BAD_REQUEST,"Error request")
    }
    const dayAccess=authencationKey(uuid,key)
    if dayAccess<0{
        return (StatusCode::BAD_REQUEST,"BAD request")
    }
    const accessToken=generayToken(req.uuid.to_string(),dayAccess).await()
    return (StatusCode::OK,Json(accessToken,dayAccess))

}

async fn get_script()->impl IntoResponse{
    return (StatusCode::OK,"120##77X012901290")
}

