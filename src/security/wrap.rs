//! Each account or recovery code protects an independent envelope of the same vault key.
pub(crate) mod sso;
use crate::{
    error::{AppError, AppResult},
    security::{
        auth::UnlockedAuth,
        identity::{Credentials, denied, gate, prepare_owner},
        vault::VaultManager,
    },
    state::AppState,
};
use axum::{Json, extract::State};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rand::Rng;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;
const ACCOUNT: &[u8] = b"opslink:account:v1";
const RESCUE: &[u8] = b"opslink:recovery:v1";

fn decode(v: &str) -> AppResult<Key> {
    let mut key = Zeroizing::new([0u8; 32]);
    if B64.decode_slice(v, &mut *key).map_err(|_| denied())? != 32 {
        return Err(denied());
    }
    Ok(key)
}
async fn derive(password: &str, salt: [u8; 16]) -> AppResult<VaultManager> {
    let password = Zeroizing::new(password.to_owned());
    tokio::task::spawn_blocking(move || {
        let mut key = Zeroizing::new([0u8; 32]);
        VaultManager::argon2_instance()?
            .hash_password_into(password.as_bytes(), &salt, &mut *key)
            .map_err(|_| denied())?;
        Ok(VaultManager::service(key))
    })
    .await
    .map_err(|_| denied())?
}
async fn wrap(key: &Key, password: &str) -> AppResult<String> {
    let mut salt = [0; 16];
    rand::rng().fill_bytes(&mut salt);
    let data = Zeroizing::new(B64.encode(&**key));
    let content = derive(password, salt)
        .await?
        .encrypt(ACCOUNT, &data)
        .await?;
    Ok(format!("{}.{}", B64.encode(salt), content))
}
pub async fn account(st: &AppState, password: &str) -> AppResult<String> {
    wrap(&st.vault.copy_key().await?, password).await
}
pub async fn open(st: &AppState, password: &str, wrapped: &str) -> AppResult<()> {
    let (salt, cipher) = wrapped.split_once('.').ok_or_else(denied)?;
    let salt = B64
        .decode(salt)
        .map_err(|_| denied())?
        .try_into()
        .map_err(|_| denied())?;
    let plain = derive(password, salt)
        .await?
        .decrypt(ACCOUNT, cipher)
        .await
        .map_err(|_| denied())?;
    st.vault.activate(&st.db, decode(&plain)?).await
}
pub fn retire_legacy(tx: &rusqlite::Transaction<'_>) -> AppResult<()> {
    tx.execute("UPDATE vault_meta SET kdf_salt='',password_hash='' WHERE NOT EXISTS(SELECT 1 FROM users WHERE role='admin' AND vault_wrap IS NULL)",[])?;
    Ok(())
}
fn rescue(code: &str) -> VaultManager {
    VaultManager::service(Zeroizing::new(blake3::derive_key(
        "OpsLink recovery 2026",
        code.as_bytes(),
    )))
}
fn digest(code: &str) -> String {
    blake3::hash(code.as_bytes()).to_hex().to_string()
}

pub async fn issue(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<Credentials>,
) -> AppResult<Json<Value>> {
    let name = auth.session.identity.username;
    let user = name.clone();
    let (hash, otp) = st
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT password,otp FROM users WHERE username=? AND disabled=0 AND role='admin'",
                [user],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )?)
        })
        .await?;
    let _permit = super::identity::CAPACITY
        .acquire()
        .await
        .map_err(|_| denied())?;
    let password = Zeroizing::new(req.password);
    let hash = tokio::task::spawn_blocking(move || {
        use argon2::{
            Argon2,
            password_hash::{PasswordVerifier, phc::PasswordHash},
        };
        Argon2::default()
            .verify_password(
                password.as_bytes(),
                &PasswordHash::new(&hash).map_err(|_| denied())?,
            )
            .map_err(|_| denied())?;
        Ok::<_, AppError>(hash)
    })
    .await
    .map_err(|_| denied())??;
    let mut step = None;
    if let Some(ref seed) = otp {
        let raw = st
            .service_key()
            .await?
            .decrypt(format!("otp:{name}").as_bytes(), seed)
            .await?;
        step = Some(super::identity::verify(&raw, &req.otp)?);
    }
    let mut codes = Vec::new();
    let mut entries = Vec::new();
    let key = Zeroizing::new(B64.encode(&*st.vault.copy_key().await?));
    for _ in 0..6 {
        let mut raw = [0u8; 20];
        rand::rng().fill_bytes(&mut raw);
        let code = data_encoding::BASE32_NOPAD.encode(&raw);
        entries.push((digest(&code), rescue(&code).encrypt(RESCUE, &key).await?));
        codes.push(code)
    }
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        if tx.execute("UPDATE users SET last_step=coalesce(?1,last_step) WHERE username=?2 AND password=?3 AND otp IS ?4 AND disabled=0 AND (?1 IS NULL OR last_step<?1) AND EXISTS(SELECT 1 FROM identities WHERE token=?5 AND username=?2)",params![step,name,hash,otp,auth.session.token_hash])?!=1{return Err(denied())}
        tx.execute("DELETE FROM recovery_codes WHERE username=?",[&name])?;
        for (id,v) in entries{tx.execute("INSERT INTO recovery_codes(digest,username,envelope) VALUES(?,?,?)",params![id,name,v])?;}
        tx.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES('user.recovery.issue',?1,?1,'success',unixepoch())",[name])?;
        tx.commit()?;Ok(())
    }).await?;
    Ok(Json(json!({"codes":codes})))
}
pub async fn recover(
    State(st): State<AppState>,
    Json(req): Json<Credentials>,
) -> AppResult<Json<Value>> {
    let _permit = gate(&req).await?;
    reset(&st, req).await?;
    Ok(Json(json!({"login_required":true})))
}
pub async fn reset(st: &AppState, req: Credentials) -> AppResult<()> {
    let code = Zeroizing::new(req.recovery.trim().to_ascii_uppercase());
    if code.len() != 32 {
        return Err(denied());
    }
    let id = digest(&code);
    let lookup = id.clone();
    let (owner, cipher) = st
        .db
        .with_conn(move |c| {
            c.query_row(
                "SELECT username,envelope FROM recovery_codes WHERE digest=?",
                [lookup],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?
            .ok_or_else(denied)
        })
        .await?;
    if owner != req.username.trim().to_ascii_lowercase() {
        return Err(denied());
    }
    let raw = rescue(&code).decrypt(RESCUE, &cipher).await?;
    let key = decode(&raw)?;
    let (_, hash, otp) = prepare_owner(st, &req).await?;
    let envelope = wrap(&key, &req.password).await?;
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        if tx.execute("DELETE FROM recovery_codes WHERE digest=? AND username=?",params![id,owner])?!=1{return Err(denied())}
        tx.execute("DELETE FROM recovery_codes WHERE username=?",[&owner])?;
        tx.execute("DELETE FROM sso_links WHERE username=?",[&owner])?;
        if tx.execute("UPDATE users SET password=?,otp=?,vault_wrap=?,last_step=-1 WHERE username=? AND disabled=0 AND role='admin'",params![hash,otp,envelope,owner])?!=1{return Err(denied())}
        tx.execute("DELETE FROM sessions WHERE token_hash IN(SELECT token FROM identities WHERE username=?)",[&owner])?;
        tx.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES('user.recovered',?1,?1,'success',unixepoch())",[owner])?;
        tx.commit()?;Ok(())
    }).await?;
    st.vault.lock().await;
    st.ssh_pool.disconnect_all().await;
    st.ss_tunnels.shutdown_all().await;
    Ok(())
}
