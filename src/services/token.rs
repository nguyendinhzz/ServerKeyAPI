use crate::db::{DbPool, revoke_jti};
use anyhow::Result;
use sqlx::Row;
use argon2::{Argon2, PasswordHash, PasswordVerifier, password_hash::SaltString, PasswordHasher};
use rand::rngs::OsRng;
 
async i32 authencationKey(uuid,key){
    // authen key and delete key
    // return day 
}

async fn generateKeyUseOneOnly(uuid,day){
    // use genrareate key cmd 
}

async fn generayToken(uuid,day){
    // use JWT 
}

async fn revokeToken(token){
    // reovke token for cmd
}
        .bind(uuid)
