//! The collector pool is private to this module. The only channel opened on it runs MONITOR_SAMPLE_SCRIPT.
use crate::{
    db::models::AuthType,
    error::{AppError, AppResult},
    security::auth::UnlockedAuth,
    ssh::ManagedSshSession,
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{OptionalExtension, params};
use russh::keys::{Algorithm, PrivateKey, ssh_key::LineEnding};
use serde_json::{Value, json};
use std::sync::Arc;

async fn target(st: &AppState, id: &str) -> AppResult<(crate::db::models::HostRecord, String)> {
    let h = st
        .db
        .get_host(id.to_owned())
        .await?
        .ok_or_else(|| AppError::NotFound("Host".into()))?;
    if h.jump_host_id.is_some() {
        return Err(AppError::BadRequest(
            "Persistent collector requires a direct SSH host".into(),
        ));
    }
    let known = st
        .db
        .get_known_host(h.hostname.clone(), h.port)
        .await?
        .ok_or_else(|| AppError::BadRequest("Connect and verify host key first".into()))?;
    let target = json!([h.username, h.hostname, h.port, known.fingerprint]).to_string();
    Ok((h, target))
}

pub(super) async fn connection(st: &AppState, id: &str) -> AppResult<Arc<ManagedSshSession>> {
    let pool = &st.monitor.collectors;
    let host = id.to_owned();
    let saved = st
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT target,secret FROM collectors WHERE host_id=?",
                [host],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?)
        })
        .await?;
    // A delegated collector never shares a transport with a manual session or client key.
    if let Some(session) = crate::security::unattended::collection_session(st, id).await? {
        return Ok(session);
    }
    if saved.is_none() && !st.vault.is_unlocked().await {
        pool.disconnect(id).await;
        return Err(AppError::VaultLocked);
    }
    if let Some(session) = pool.get_healthy_cached(id).await {
        // A TCP connection can outlive a trust change or an inventory update.
        // Check the current host, user and pin before sending a sampling command.
        let h = st
            .db
            .get_host(id.into())
            .await?
            .ok_or_else(|| AppError::NotFound("Host".into()))?;
        let trusted = st.db.get_known_host(h.hostname.clone(), h.port).await?;
        if session.stamp != h.updated_at
            || session.hostname != h.hostname
            || session.port != h.port
            || trusted
                .as_ref()
                .is_none_or(|k| k.fingerprint != session.fingerprint)
            || saved.as_ref().is_some_and(|(pin, _)| {
                h.jump_host_id.is_some()
                    || pin
                        != &json!([h.username, h.hostname, h.port, session.fingerprint]).to_string()
            })
        {
            pool.disconnect(id).await;
            return Err(AppError::Conflict(
                "Collector identity changed. Verify host key".into(),
            ));
        }
        return Ok(session);
    }
    if let Some((pinned, key)) = saved {
        let (mut h, current) = target(st, id).await?;
        if pinned != current {
            return Err(AppError::Conflict(
                "Collector identity changed. Re-enroll required".into(),
            ));
        }
        h.auth_type = AuthType::PrivateKey;
        h.encrypted_private_key = Some(key);
        h.encrypted_password = None;
        h.encrypted_passphrase = None;
        return pool
            .connect_single_hop(&h, None, &st.db, st.service_key().await?)
            .await;
    }
    pool.get_or_connect(id, &st.db, &st.vault).await
}

pub async fn manage(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<Value>,
) -> AppResult<Json<Value>> {
    let host = id.clone();
    if req["action"] == "revoke" {
        st.db
            .with_conn(move |c| {
                c.execute("DELETE FROM collectors WHERE host_id=?", [host])?;
                Ok(())
            })
            .await?;
        st.monitor.disconnect(&id).await;
        st.monitor.clear_host_state(&id).await;
        return Ok(Json(json!({"revoked":true})));
    }
    if req["action"] == "verify" {
        st.monitor.disconnect(&id).await;
        st.monitor.background(&id, &st).await?;
        return Ok(Json(json!({"verified":true})));
    }
    if req["action"] != "generate" {
        return Err(AppError::BadRequest("Collector action".into()));
    }
    let (_, target) = target(&st, &id).await?;
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map_err(|_| AppError::Internal("Key generation".into()))?;
    let raw = key
        .to_openssh(LineEnding::LF)
        .map_err(|_| AppError::Internal("OpenSSH encoding".into()))?;
    let secret = st
        .service_key()
        .await?
        .encrypt(format!("host:{id}:private_key").as_bytes(), &raw)
        .await?;
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|_| AppError::Internal("OpenSSH encoding".into()))?;
    let script = STANDARD.encode(super::collector::MONITOR_SAMPLE_SCRIPT);
    let line = format!(
        "restrict,command=\"printf %s {script} | base64 -d | sh\" {public} opslink-monitor-{id}"
    );
    if line.len() >= 8192 {
        return Err(AppError::Internal(
            "Collector key line exceeds portable length".into(),
        ));
    }
    let actor = auth.session.identity.username;
    let saved=st.db.with_conn(move|c|{
    let n=c.execute("INSERT OR IGNORE INTO collectors VALUES(?,?,?,?)",params![host,target,secret,line])?;
    if n>0{c.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES('collector.generate',?,?,'success',unixepoch())",params![host,actor])?;}
    Ok(c.query_row("SELECT public FROM collectors WHERE host_id=?",[host],|r|r.get::<_,String>(0))?)
 }).await?;
    st.monitor.disconnect(&id).await;
    Ok(Json(json!({"line":saved})))
}
