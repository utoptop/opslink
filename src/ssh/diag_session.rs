use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use tokio::sync::{RwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::db::models::NewAuditLog;
use crate::error::{AppError, AppResult};
use crate::ssh::ManagedSshSession;
use crate::state::AppState;

const DEFAULT_SESSION_TTL_SECS: u64 = 300;
const MIN_SESSION_TTL_SECS: u64 = 60;
const MAX_SESSION_TTL_SECS: u64 = 900;
const IDLE_TIMEOUT_SECS: i64 = 180;
const MAX_SESSIONS_PER_USER: usize = 6;
const MAX_SESSIONS_PER_USER_HOST: usize = 2;
const MAX_CONCURRENT_DIAG_PER_SESSION: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagSessionState {
    Open,
    Closed,
    Expired,
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagSessionSnapshot {
    pub session_id: String,
    pub host_id: String,
    pub host_name: String,
    pub ai_session_id: String,
    pub purpose: String,
    pub state: DiagSessionState,
    pub created_at: String,
    pub last_active_at: String,
    pub expires_at: String,
    pub remaining_secs: i64,
    pub command_count: usize,
    pub in_flight: usize,
    pub ssh_connected: bool,
    pub ssh_active_channels: usize,
    pub ssh_fingerprint_prefix: String,
}

struct DiagSessionEntry {
    id: String,
    owner_username: String,
    host_id: String,
    host_name: String,
    ai_session_id: String,
    purpose: String,
    created_at: DateTime<Utc>,
    last_active_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    state: DiagSessionState,
    command_count: usize,
    in_flight: Arc<AtomicUsize>,
    semaphore: Arc<Semaphore>,
    cancel: CancellationToken,
    ssh_fingerprint: String,
}

impl DiagSessionEntry {
    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.state != DiagSessionState::Open
            || now >= self.expires_at
            || (now - self.last_active_at).num_seconds() >= IDLE_TIMEOUT_SECS
    }

    fn snapshot(&self, now: DateTime<Utc>, ssh_connected: bool, ssh_active_channels: usize) -> DiagSessionSnapshot {
        let hard_rem = (self.expires_at - now).num_seconds().max(0);
        let idle_rem = (IDLE_TIMEOUT_SECS - (now - self.last_active_at).num_seconds()).max(0);
        let remaining_secs = if self.state == DiagSessionState::Open {
            hard_rem.min(idle_rem)
        } else {
            0
        };
        let fp_prefix = if self.ssh_fingerprint.len() > 22 {
            format!("{}…", &self.ssh_fingerprint[..self.ssh_fingerprint.floor_char_boundary(22)])
        } else {
            self.ssh_fingerprint.clone()
        };
        DiagSessionSnapshot {
            session_id: self.id.clone(),
            host_id: self.host_id.clone(),
            host_name: self.host_name.clone(),
            ai_session_id: self.ai_session_id.clone(),
            purpose: self.purpose.clone(),
            state: self.state,
            created_at: self.created_at.to_rfc3339(),
            last_active_at: self.last_active_at.to_rfc3339(),
            expires_at: self.expires_at.to_rfc3339(),
            remaining_secs,
            command_count: self.command_count,
            in_flight: self.in_flight.load(Ordering::Relaxed),
            ssh_connected,
            ssh_active_channels,
            ssh_fingerprint_prefix: fp_prefix,
        }
    }
}

/// Guard holding a concurrency permit and active in-flight counter on a diagnostic session.
pub struct DiagExecLease {
    pub session_id: String,
    pub ssh: Arc<ManagedSshSession>,
    pub cancel: CancellationToken,
    _permit: tokio::sync::OwnedSemaphorePermit,
    in_flight: Arc<AtomicUsize>,
}

impl Drop for DiagExecLease {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Manages controlled, time-bounded, strictly user+host-scoped AI diagnostic SSH sessions
/// multiplexed on top of OpsLink's shared `SshPool`.
#[derive(Default)]
pub struct DiagSessionManager {
    sessions: RwLock<HashMap<String, DiagSessionEntry>>,
}

impl DiagSessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reaps expired or idle sessions, cancelling their tokens to release remote channels.
    pub async fn reap_expired(&self) -> usize {
        let now = Utc::now();
        let expired_tokens: Vec<CancellationToken> = {
            let mut map = self.sessions.write().await;
            let mut expired_ids = Vec::new();
            for (id, entry) in map.iter_mut() {
                if entry.state == DiagSessionState::Open && entry.is_expired(now) {
                    entry.state = DiagSessionState::Expired;
                    expired_ids.push(id.clone());
                } else if entry.state != DiagSessionState::Open
                    && (now - entry.last_active_at).num_seconds() > 300
                {
                    expired_ids.push(id.clone());
                }
            }
            let mut tokens = Vec::new();
            for id in expired_ids {
                if let Some(entry) = map.remove(&id) {
                    tokens.push(entry.cancel);
                }
            }
            tokens
        };
        let count = expired_tokens.len();
        for tok in expired_tokens {
            tok.cancel();
        }
        count
    }

    /// Opens a controlled AI diagnostic SSH session bound strictly to `(owner_username, host_id)`.
    /// Reuses `state.ssh_pool` and NEVER exposes SSH credentials.
    #[allow(clippy::too_many_arguments)]
    pub async fn open(
        &self,
        state: &AppState,
        owner_username: &str,
        host_id: &str,
        host_name: &str,
        ai_session_id: &str,
        ttl_secs: Option<u64>,
        purpose: Option<&str>,
    ) -> AppResult<DiagSessionSnapshot> {
        self.reap_expired().await;

        let ttl = ttl_secs
            .unwrap_or(DEFAULT_SESSION_TTL_SECS)
            .clamp(MIN_SESSION_TTL_SECS, MAX_SESSION_TTL_SECS);
        let purpose_clean = purpose
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(160).collect::<String>())
            .unwrap_or_else(|| "AI structured SSH diagnostics".to_string());

        // Enforce per-user and per-(user, host) active session limits.
        {
            let map = self.sessions.read().await;
            let now = Utc::now();
            let user_active = map
                .values()
                .filter(|s| s.owner_username == owner_username && !s.is_expired(now))
                .count();
            if user_active >= MAX_SESSIONS_PER_USER {
                return Err(AppError::Conflict(format!(
                    "Diagnostic session limit reached ({MAX_SESSIONS_PER_USER} active sessions per user). Close an existing session first."
                )));
            }
            let host_active = map
                .values()
                .filter(|s| {
                    s.owner_username == owner_username
                        && s.host_id == host_id
                        && !s.is_expired(now)
                })
                .count();
            if host_active >= MAX_SESSIONS_PER_USER_HOST {
                return Err(AppError::Conflict(format!(
                    "Diagnostic session limit reached for host '{host_name}' ({MAX_SESSIONS_PER_USER_HOST} active sessions). Reuse or close an existing session."
                )));
            }
        }

        // Reuse the shared multiplexed SSH pool!
        let ssh = state
            .ssh_pool
            .get_or_connect(host_id, &state.db, &state.vault)
            .await?;

        let now = Utc::now();
        let id = Uuid::new_v4().to_string();
        let entry = DiagSessionEntry {
            id: id.clone(),
            owner_username: owner_username.to_string(),
            host_id: host_id.to_string(),
            host_name: host_name.to_string(),
            ai_session_id: ai_session_id.to_string(),
            purpose: purpose_clean.clone(),
            created_at: now,
            last_active_at: now,
            expires_at: now + chrono::Duration::seconds(ttl as i64),
            state: DiagSessionState::Open,
            command_count: 0,
            in_flight: Arc::new(AtomicUsize::new(0)),
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DIAG_PER_SESSION)),
            cancel: CancellationToken::new(),
            ssh_fingerprint: ssh.fingerprint.clone(),
        };

        let snap = entry.snapshot(now, !ssh.is_closed(), ssh.active_channels());
        {
            let mut map = self.sessions.write().await;
            map.insert(id.clone(), entry);
        }

        // Schedule automatic TTL expiry cleanup.
        let sessions_ref = state.diag_sessions.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(ttl + 2)).await;
            sessions_ref.reap_expired().await;
        });

        let _ = state
            .db
            .insert_audit_log(NewAuditLog {
                category: "ai_ssh_session".to_string(),
                host_id: Some(host_id.to_string()),
                host_name: Some(host_name.to_string()),
                action: "ssh_session_open".to_string(),
                summary: format!(
                    "Opened controlled AI SSH diagnostic session {} (ttl={}s) for user {}",
                    &id[..8],
                    ttl,
                    owner_username
                ),
                status: "ok".to_string(),
                details_json: json!({
                    "session_id": id,
                    "owner": owner_username,
                    "ai_session_id": ai_session_id,
                    "ttl_secs": ttl,
                    "purpose": purpose_clean,
                })
                .to_string(),
            })
            .await;

        Ok(snap)
    }

    /// Returns diagnostic session status for the calling user (optionally filtered by session_id or host_id).
    /// Cross-user access is strictly rejected.
    pub async fn status(
        &self,
        state: &AppState,
        owner_username: &str,
        session_id: Option<&str>,
        host_id: Option<&str>,
    ) -> AppResult<Vec<DiagSessionSnapshot>> {
        self.reap_expired().await;
        let now = Utc::now();
        let ssh_metrics = state.ssh_pool.status_snapshot().await;

        let map = self.sessions.read().await;
        if let Some(sid) = session_id {
            let Some(entry) = map.get(sid) else {
                return Err(AppError::NotFound(format!(
                    "Diagnostic session '{sid}' not found or expired"
                )));
            };
            if entry.owner_username != owner_username {
                return Err(AppError::Unauthorized(
                    "Cross-user diagnostic session access denied".to_string(),
                ));
            }
            if let Some(hid) = host_id
                && entry.host_id != hid
            {
                return Err(AppError::Unauthorized(
                    "Cross-host diagnostic session access denied".to_string(),
                ));
            }
            let m = ssh_metrics.get(&entry.host_id).copied().unwrap_or_default();
            return Ok(vec![entry.snapshot(now, m.connected, m.active_channels)]);
        }

        let mut list = Vec::new();
        for entry in map.values() {
            if entry.owner_username != owner_username {
                continue;
            }
            if let Some(hid) = host_id
                && entry.host_id != hid
            {
                continue;
            }
            let m = ssh_metrics.get(&entry.host_id).copied().unwrap_or_default();
            list.push(entry.snapshot(now, m.connected, m.active_channels));
        }
        list.sort_by(|a, b| b.last_active_at.cmp(&a.last_active_at));
        Ok(list)
    }

    /// Explicitly closes a diagnostic session owned by `owner_username`, cancelling any in-flight probes.
    pub async fn close(
        &self,
        state: &AppState,
        owner_username: &str,
        session_id: &str,
        reason: &str,
    ) -> AppResult<DiagSessionSnapshot> {
        self.reap_expired().await;
        let now = Utc::now();

        let removed = {
            let mut map = self.sessions.write().await;
            let Some(entry) = map.get(session_id) else {
                return Err(AppError::NotFound(format!(
                    "Diagnostic session '{session_id}' not found or already closed"
                )));
            };
            if entry.owner_username != owner_username {
                return Err(AppError::Unauthorized(
                    "Cross-user diagnostic session close denied".to_string(),
                ));
            }
            let mut entry = map.remove(session_id).unwrap();
            entry.state = DiagSessionState::Closed;
            entry
        };

        removed.cancel.cancel();
        let m = state.ssh_pool.host_status(&removed.host_id).await;
        let snap = removed.snapshot(now, m.connected, m.active_channels);

        let _ = state
            .db
            .insert_audit_log(NewAuditLog {
                category: "ai_ssh_session".to_string(),
                host_id: Some(removed.host_id.clone()),
                host_name: Some(removed.host_name.clone()),
                action: "ssh_session_close".to_string(),
                summary: format!(
                    "Closed diagnostic session {} ({reason}, commands={})",
                    &removed.id[..8.min(removed.id.len())],
                    removed.command_count
                ),
                status: "ok".to_string(),
                details_json: json!({
                    "session_id": removed.id,
                    "owner": owner_username,
                    "reason": reason,
                    "command_count": removed.command_count,
                })
                .to_string(),
            })
            .await;

        Ok(snap)
    }

    /// Validates ownership + host binding + session liveness, auto-opens a reusable session for
    /// `(owner_username, host_id)` if `session_id` is omitted, and acquires a bounded concurrency lease.
    pub async fn acquire_exec_lease(
        &self,
        state: &AppState,
        owner_username: &str,
        host_id: &str,
        host_name: &str,
        ai_session_id: &str,
        session_id: Option<&str>,
    ) -> AppResult<DiagExecLease> {
        self.reap_expired().await;

        let target_session_id = if let Some(sid) = session_id.filter(|s| !s.trim().is_empty()) {
            sid.trim().to_string()
        } else {
            // Reuse an existing open session owned by this exact user & bound to this exact host.
            let existing = {
                let map = self.sessions.read().await;
                let now = Utc::now();
                map.values()
                    .find(|s| {
                        s.owner_username == owner_username
                            && s.host_id == host_id
                            && !s.is_expired(now)
                    })
                    .map(|s| s.id.clone())
            };
            if let Some(id) = existing {
                id
            } else {
                let opened = self
                    .open(
                        state,
                        owner_username,
                        host_id,
                        host_name,
                        ai_session_id,
                        Some(DEFAULT_SESSION_TTL_SECS),
                        Some("Auto-opened for structured AI SSH diagnostic"),
                    )
                    .await?;
                opened.session_id
            }
        };

        let (semaphore, in_flight, cancel) = {
            let mut map = self.sessions.write().await;
            let now = Utc::now();
            let Some(entry) = map.get_mut(&target_session_id) else {
                return Err(AppError::NotFound(format!(
                    "Diagnostic session '{target_session_id}' not found or expired. Call ssh_session_open to create a new session."
                )));
            };
            if entry.owner_username != owner_username {
                return Err(AppError::Unauthorized(
                    "Diagnostic session belongs to another user (cross-user reuse forbidden)"
                        .to_string(),
                ));
            }
            if entry.host_id != host_id {
                return Err(AppError::Unauthorized(format!(
                    "Diagnostic session '{target_session_id}' is bound to host '{}' and cannot be reused on '{}'",
                    entry.host_name, host_name
                )));
            }
            if entry.is_expired(now) {
                entry.state = DiagSessionState::Expired;
                entry.cancel.cancel();
                return Err(AppError::Conflict(format!(
                    "Diagnostic session '{target_session_id}' expired. Call ssh_session_open."
                )));
            }
            entry.last_active_at = now;
            entry.command_count += 1;
            (
                entry.semaphore.clone(),
                entry.in_flight.clone(),
                entry.cancel.clone(),
            )
        };

        let permit = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(AppError::Conflict(format!(
                    "Diagnostic session '{target_session_id}' was closed or cancelled"
                )));
            }
            acquired = tokio::time::timeout(Duration::from_secs(20), semaphore.acquire_owned()) => {
                match acquired {
                    Ok(Ok(p)) => p,
                    Ok(Err(_)) => {
                        return Err(AppError::Conflict(format!(
                            "Diagnostic session '{target_session_id}' closed"
                        )));
                    }
                    Err(_) => {
                        return Err(AppError::Conflict(format!(
                            "Diagnostic session '{target_session_id}' concurrency limit reached ({MAX_CONCURRENT_DIAG_PER_SESSION} concurrent probes)"
                        )));
                    }
                }
            }
        };

        let ssh = state
            .ssh_pool
            .get_or_connect(host_id, &state.db, &state.vault)
            .await?;

        in_flight.fetch_add(1, Ordering::Relaxed);
        Ok(DiagExecLease {
            session_id: target_session_id,
            ssh,
            cancel,
            _permit: permit,
            in_flight,
        })
    }

    /// Cancels and removes all diagnostic sessions bound to a specific host (e.g. host disconnect/delete).
    pub async fn close_for_host(&self, host_id: &str) {
        let tokens: Vec<CancellationToken> = {
            let mut map = self.sessions.write().await;
            let ids: Vec<String> = map
                .iter()
                .filter(|(_, e)| e.host_id == host_id)
                .map(|(id, _)| id.clone())
                .collect();
            let mut toks = Vec::new();
            for id in ids {
                if let Some(entry) = map.remove(&id) {
                    toks.push(entry.cancel);
                }
            }
            toks
        };
        for t in tokens {
            t.cancel();
        }
    }

    /// Cancels and clears all diagnostic sessions (e.g. Vault lock / shutdown).
    pub async fn close_all(&self) {
        let tokens: Vec<CancellationToken> = {
            let mut map = self.sessions.write().await;
            map.drain().map(|(_, e)| e.cancel).collect()
        };
        for t in tokens {
            t.cancel();
        }
    }
}
