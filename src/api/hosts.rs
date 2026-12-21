use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::Utc;
use russh::keys::decode_secret_key;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::Database;
use crate::db::models::{AuthType, HostDto, HostRecord, KnownHostRecord};
use crate::error::{AppError, AppResult};
use crate::security::auth::UnlockedAuth;
use crate::ssh::pool::ConnectionMetrics;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct CreateHostRequest {
    pub name: String,
    pub hostname: String,
    pub port: Option<u16>,
    pub username: String,
    pub auth_type: AuthType,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
    pub jump_host_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Deserialize)]
pub struct UpdateHostRequest {
    pub name: String,
    pub hostname: String,
    pub port: Option<u16>,
    pub username: String,
    pub auth_type: AuthType,
    /// When omitted/None, preserves existing encrypted password.
    pub password: Option<String>,
    /// When omitted/None, preserves existing encrypted private key.
    pub private_key: Option<String>,
    /// When omitted/None, preserves existing encrypted passphrase unless clear_passphrase=true.
    pub passphrase: Option<String>,
    #[serde(default)]
    pub clear_passphrase: bool,
    pub jump_host_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Deserialize)]
pub struct TrustKeyRequest {
    pub algorithm: String,
    pub fingerprint: String,
}

#[derive(Serialize)]
pub struct TestHostResponse {
    pub ok: bool,
    pub latency_ms: u64,
    pub algorithm: String,
    pub fingerprint: String,
    pub remote_uname: String,
    pub active_channels: usize,
}

fn to_dto(
    host: HostRecord,
    known_hosts: &HashMap<(String, u16), KnownHostRecord>,
    pool_metrics: &HashMap<String, ConnectionMetrics>,
) -> HostDto {
    let kh = known_hosts
        .get(&(host.hostname.clone(), host.port))
        .cloned();
    let metrics = pool_metrics.get(&host.id).copied().unwrap_or_default();
    HostDto {
        id: host.id,
        name: host.name,
        hostname: host.hostname,
        port: host.port,
        username: host.username,
        auth_type: host.auth_type,
        has_password: host.encrypted_password.is_some(),
        has_private_key: host.encrypted_private_key.is_some(),
        has_passphrase: host.encrypted_passphrase.is_some(),
        jump_host_id: host.jump_host_id,
        tags: host.tags,
        notes: host.notes,
        known_host: kh,
        connected: metrics.connected,
        active_channels: metrics.active_channels,
        created_at: host.created_at,
        updated_at: host.updated_at,
    }
}

fn validate_basic_host_fields(
    name: &str,
    hostname: &str,
    port: u16,
    username: &str,
) -> AppResult<()> {
    if name.trim().is_empty() {
        return Err(AppError::BadRequest("Host name is required".to_string()));
    }
    if hostname.trim().is_empty() {
        return Err(AppError::BadRequest("Hostname is required".to_string()));
    }
    if port == 0 {
        return Err(AppError::BadRequest(
            "Port must be between 1 and 65535".to_string(),
        ));
    }
    if username.trim().is_empty() {
        return Err(AppError::BadRequest("Username is required".to_string()));
    }
    Ok(())
}

async fn validate_jump_host(
    db: &Database,
    self_id: &str,
    jump_host_id: Option<&str>,
) -> AppResult<()> {
    let Some(mut cursor) = jump_host_id.map(str::to_string) else {
        return Ok(());
    };
    if cursor == self_id {
        return Err(AppError::BadRequest(
            "A host cannot use itself as a ProxyJump host".to_string(),
        ));
    }

    let mut visited = HashSet::new();
    visited.insert(self_id.to_string());
    let mut hops = 0usize;

    while let Some(next_id) = Some(cursor) {
        if !visited.insert(next_id.clone()) {
            return Err(AppError::BadRequest(
                "Cyclic ProxyJump configuration detected".to_string(),
            ));
        }
        hops += 1;
        if hops > 5 {
            return Err(AppError::BadRequest(
                "ProxyJump chain exceeds maximum depth of 5".to_string(),
            ));
        }
        let target = db.get_host(next_id.clone()).await?.ok_or_else(|| {
            AppError::BadRequest(format!("ProxyJump host '{next_id}' does not exist"))
        })?;
        match target.jump_host_id {
            Some(parent) => cursor = parent,
            None => break,
        }
    }
    Ok(())
}

pub async fn list_hosts(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
) -> AppResult<Json<Vec<HostDto>>> {
    let hosts = state.db.list_hosts().await?;
    let kh_list = state.db.list_known_hosts().await?;
    let known_map: HashMap<(String, u16), KnownHostRecord> = kh_list
        .into_iter()
        .map(|kh| ((kh.hostname.clone(), kh.port), kh))
        .collect();
    let metrics = state.ssh_pool.status_snapshot().await;

    let dtos = hosts
        .into_iter()
        .map(|h| to_dto(h, &known_map, &metrics))
        .collect();
    Ok(Json(dtos))
}

pub async fn get_host(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<HostDto>> {
    let host = state
        .db
        .get_host(id.clone())
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Host '{id}' not found")))?;
    let kh = state
        .db
        .get_known_host(host.hostname.clone(), host.port)
        .await?;
    let metrics = state.ssh_pool.host_status(&host.id).await;
    let mut kh_map = HashMap::new();
    if let Some(k) = kh {
        kh_map.insert((k.hostname.clone(), k.port), k);
    }
    let mut m_map = HashMap::new();
    m_map.insert(host.id.clone(), metrics);

    Ok(Json(to_dto(host, &kh_map, &m_map)))
}

pub async fn create_host(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Json(req): Json<CreateHostRequest>,
) -> AppResult<(StatusCode, Json<HostDto>)> {
    let port = req.port.unwrap_or(22);
    validate_basic_host_fields(&req.name, &req.hostname, port, &req.username)?;

    let id = Uuid::new_v4().to_string();
    let jump_host_id = req
        .jump_host_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    validate_jump_host(&state.db, &id, jump_host_id.as_deref()).await?;

    let mut encrypted_password = None;
    let mut encrypted_private_key = None;
    let mut encrypted_passphrase = None;

    match req.auth_type {
        AuthType::Password => {
            let pw = req
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Password is required for password authentication".to_string(),
                    )
                })?;
            let aad = format!("host:{id}:password");
            encrypted_password = Some(state.vault.encrypt(aad.as_bytes(), pw).await?);
        }
        AuthType::PrivateKey => {
            let key = req
                .private_key
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Private key is required for private_key authentication".to_string(),
                    )
                })?;
            let passphrase = req.passphrase.as_deref().filter(|s| !s.is_empty());
            decode_secret_key(key, passphrase).map_err(|e| {
                AppError::BadRequest(format!("Invalid SSH private key or passphrase: {e}"))
            })?;

            let key_aad = format!("host:{id}:private_key");
            encrypted_private_key = Some(state.vault.encrypt(key_aad.as_bytes(), key).await?);
            if let Some(pp) = passphrase {
                let pp_aad = format!("host:{id}:passphrase");
                encrypted_passphrase = Some(state.vault.encrypt(pp_aad.as_bytes(), pp).await?);
            }
        }
    }

    let now = Utc::now().to_rfc3339();
    let record = HostRecord {
        id: id.clone(),
        name: req.name.trim().to_string(),
        hostname: req.hostname.trim().to_string(),
        port,
        username: req.username.trim().to_string(),
        auth_type: req.auth_type,
        encrypted_password,
        encrypted_private_key,
        encrypted_passphrase,
        jump_host_id,
        tags: req
            .tags
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        notes: req.notes,
        created_at: now.clone(),
        updated_at: now,
    };

    state.db.insert_host(record.clone()).await?;

    let kh = state
        .db
        .get_known_host(record.hostname.clone(), record.port)
        .await?;
    let mut kh_map = HashMap::new();
    if let Some(k) = kh {
        kh_map.insert((k.hostname.clone(), k.port), k);
    }
    let dto = to_dto(record, &kh_map, &HashMap::new());
    Ok((StatusCode::CREATED, Json(dto)))
}

pub async fn update_host(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<UpdateHostRequest>,
) -> AppResult<Json<HostDto>> {
    let existing = state
        .db
        .get_host(id.clone())
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Host '{id}' not found")))?;

    let port = req.port.unwrap_or(22);
    validate_basic_host_fields(&req.name, &req.hostname, port, &req.username)?;

    let jump_host_id = req
        .jump_host_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    validate_jump_host(&state.db, &id, jump_host_id.as_deref()).await?;

    let mut encrypted_password = existing.encrypted_password.clone();
    let mut encrypted_private_key = existing.encrypted_private_key.clone();
    let mut encrypted_passphrase = existing.encrypted_passphrase.clone();
    let mut credentials_changed = false;

    match req.auth_type {
        AuthType::Password => {
            if let Some(pw) = req.password.as_deref().filter(|s| !s.is_empty()) {
                let aad = format!("host:{id}:password");
                encrypted_password = Some(state.vault.encrypt(aad.as_bytes(), pw).await?);
                credentials_changed = true;
            }
            if encrypted_password.is_none() {
                return Err(AppError::BadRequest(
                    "Password is required for password authentication".to_string(),
                ));
            }
            encrypted_private_key = None;
            encrypted_passphrase = None;
        }
        AuthType::PrivateKey => {
            if req.clear_passphrase {
                encrypted_passphrase = None;
                credentials_changed = true;
            }
            let new_key = req.private_key.as_deref().filter(|s| !s.trim().is_empty());
            let new_pp = req.passphrase.as_deref().filter(|s| !s.is_empty());

            if let Some(key) = new_key {
                let effective_pp = if let Some(pp) = new_pp {
                    Some(zeroize::Zeroizing::new(pp.to_string()))
                } else if let Some(enc_pp) = encrypted_passphrase.as_deref() {
                    let pp_aad = format!("host:{id}:passphrase");
                    Some(state.vault.decrypt(pp_aad.as_bytes(), enc_pp).await?)
                } else {
                    None
                };

                decode_secret_key(key, effective_pp.as_deref().map(String::as_str)).map_err(
                    |e| AppError::BadRequest(format!("Invalid SSH private key or passphrase: {e}")),
                )?;
                let key_aad = format!("host:{id}:private_key");
                encrypted_private_key = Some(state.vault.encrypt(key_aad.as_bytes(), key).await?);
                credentials_changed = true;
            }

            if let Some(pp) = new_pp {
                // Validate passphrase against current key if key wasn't just validated above.
                if new_key.is_none()
                    && let Some(enc_key) = encrypted_private_key.as_deref()
                {
                    let key_aad = format!("host:{id}:private_key");
                    let cur_key = state.vault.decrypt(key_aad.as_bytes(), enc_key).await?;
                    decode_secret_key(cur_key.as_str(), Some(pp)).map_err(|e| {
                        AppError::BadRequest(format!(
                            "Passphrase does not decrypt stored SSH private key: {e}"
                        ))
                    })?;
                }
                let pp_aad = format!("host:{id}:passphrase");
                encrypted_passphrase = Some(state.vault.encrypt(pp_aad.as_bytes(), pp).await?);
                credentials_changed = true;
            }

            if encrypted_private_key.is_none() {
                return Err(AppError::BadRequest(
                    "Private key is required for private_key authentication".to_string(),
                ));
            }
            encrypted_password = None;
        }
    }

    let endpoint_changed = existing.hostname != req.hostname.trim()
        || existing.port != port
        || existing.username != req.username.trim()
        || existing.auth_type != req.auth_type
        || existing.jump_host_id != jump_host_id
        || credentials_changed;

    let updated = HostRecord {
        id: id.clone(),
        name: req.name.trim().to_string(),
        hostname: req.hostname.trim().to_string(),
        port,
        username: req.username.trim().to_string(),
        auth_type: req.auth_type,
        encrypted_password,
        encrypted_private_key,
        encrypted_passphrase,
        jump_host_id,
        tags: req
            .tags
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        notes: req.notes,
        created_at: existing.created_at,
        updated_at: Utc::now().to_rfc3339(),
    };

    state.db.update_host(updated.clone()).await?;

    if endpoint_changed {
        state.diag_sessions.close_for_host(&id).await;
        state.collab_terminals.clear_for_host(&id).await;
        state.ssh_pool.disconnect(&id).await;
        state.monitor.disconnect(&id).await;
    }

    let kh = state
        .db
        .get_known_host(updated.hostname.clone(), updated.port)
        .await?;
    let metrics = state.ssh_pool.host_status(&id).await;
    let mut kh_map = HashMap::new();
    if let Some(k) = kh {
        kh_map.insert((k.hostname.clone(), k.port), k);
    }
    let mut m_map = HashMap::new();
    m_map.insert(id, metrics);
    Ok(Json(to_dto(updated, &kh_map, &m_map)))
}

pub async fn delete_host(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    state.diag_sessions.close_for_host(&id).await;
    state.collab_terminals.clear_for_host(&id).await;
    state.ssh_pool.disconnect(&id).await;
    state.monitor.disconnect(&id).await;
    state.monitor.clear_host_state(&id).await;
    let deleted = state.db.delete_host(id.clone()).await?;
    if !deleted {
        return Err(AppError::NotFound(format!("Host '{id}' not found")));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test_host(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<TestHostResponse>> {
    let started = Instant::now();
    let session = state
        .ssh_pool
        .get_or_connect(&id, &state.db, &state.vault)
        .await?;

    let exec = session
        .exec_command(
            "uname -srm 2>/dev/null || echo ok",
            Duration::from_secs(5),
            4096,
        )
        .await?;
    let latency_ms = started.elapsed().as_millis() as u64;

    Ok(Json(TestHostResponse {
        ok: true,
        latency_ms,
        algorithm: session.algorithm.clone(),
        fingerprint: session.fingerprint.clone(),
        remote_uname: exec.stdout.trim().to_string(),
        active_channels: session.active_channels(),
    }))
}

pub async fn disconnect_host(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    state.diag_sessions.close_for_host(&id).await;
    state.collab_terminals.clear_for_host(&id).await;
    let disconnected = state.ssh_pool.disconnect(&id).await;
    state.monitor.disconnect(&id).await;
    Ok(Json(serde_json::json!({ "disconnected": disconnected })))
}

pub async fn trust_host_key(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
    Json(req): Json<TrustKeyRequest>,
) -> AppResult<Json<KnownHostRecord>> {
    let host = state
        .db
        .get_host(id.clone())
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Host '{id}' not found")))?;

    if !req.fingerprint.starts_with("SHA256:") || req.fingerprint.len() < 16 {
        return Err(AppError::BadRequest(
            "Invalid SSH SHA256 fingerprint format".to_string(),
        ));
    }
    if req.algorithm.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Key algorithm is required".to_string(),
        ));
    }

    let now = Utc::now().to_rfc3339();
    let record = KnownHostRecord {
        hostname: host.hostname,
        port: host.port,
        algorithm: req.algorithm.trim().to_string(),
        fingerprint: req.fingerprint.trim().to_string(),
        first_seen_at: now.clone(),
        last_seen_at: now,
    };
    state.db.upsert_known_host(record.clone()).await?;
    state.diag_sessions.close_for_host(&id).await;
    state.collab_terminals.clear_for_host(&id).await;
    state.ssh_pool.disconnect(&id).await;
    state.monitor.disconnect(&id).await;
    Ok(Json(record))
}

pub async fn clear_known_host(
    State(state): State<AppState>,
    _auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    let host = state
        .db
        .get_host(id.clone())
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Host '{id}' not found")))?;
    state.diag_sessions.close_for_host(&id).await;
    state.collab_terminals.clear_for_host(&id).await;
    state.ssh_pool.disconnect(&id).await;
    state.monitor.disconnect(&id).await;
    let _ = state.db.delete_known_host(host.hostname, host.port).await?;
    Ok(StatusCode::NO_CONTENT)
}
