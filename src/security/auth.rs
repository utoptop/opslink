use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use sha2::{Digest, Sha256};

use crate::db::Database;
use crate::db::models::SessionRecord;
use crate::error::{AppError, AppResult};
use crate::state::AppState;

pub const SESSION_COOKIE_NAME: &str = "aegis_session";

pub fn hash_session_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

pub async fn create_session(db: &Database, ttl_secs: u64) -> AppResult<String> {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let raw_token = URL_SAFE_NO_PAD.encode(bytes);
    let token_hash = hash_session_token(&raw_token);

    let now = Utc::now();
    let expires_at = now + Duration::seconds(ttl_secs as i64);

    db.insert_session(SessionRecord {
        token_hash,
        created_at: now.to_rfc3339(),
        expires_at: expires_at.to_rfc3339(),
        last_seen_at: now.to_rfc3339(),
    })
    .await?;

    Ok(raw_token)
}

pub fn build_session_cookie(raw_token: String, ttl_secs: u64, secure: bool) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, raw_token))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .path("/")
        .max_age(time::Duration::seconds(ttl_secs as i64))
        .build()
}

pub fn build_clear_cookie(secure: bool) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, ""))
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .path("/")
        .max_age(time::Duration::ZERO)
        .build()
}

pub async fn validate_session_token(db: &Database, raw_token: &str) -> AppResult<Option<String>> {
    if raw_token.is_empty() {
        return Ok(None);
    }
    let token_hash = hash_session_token(raw_token);
    let Some(record) = db.get_session(token_hash.clone()).await? else {
        return Ok(None);
    };
    let expires = DateTime::parse_from_rfc3339(&record.expires_at)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now() - Duration::seconds(1));

    if expires <= Utc::now() {
        let _ = db.delete_session(token_hash).await;
        return Ok(None);
    }

    // Activity is informational. Expiration and revocation are checked every time.
    let now = Utc::now();
    if DateTime::parse_from_rfc3339(&record.last_seen_at).map_or(true, |last| {
        now.signed_duration_since(last) >= Duration::seconds(60)
    }) {
        db.touch_session(token_hash.clone(), now.to_rfc3339())
            .await?;
    }
    Ok(Some(token_hash))
}

/// Extractor requiring a valid HttpOnly session cookie (vault may be locked).
#[derive(Debug, Clone)]
pub struct AuthSession {
    pub token_hash: String,
    pub identity: super::identity::Identity,
}

impl FromRequestParts<AppState> for AuthSession {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_request_parts(parts, state)
            .await
            .map_err(|_| AppError::Unauthorized("Missing cookie jar".to_string()))?;
        let raw_token = jar
            .get(SESSION_COOKIE_NAME)
            .map(|c| c.value().to_string())
            .ok_or_else(|| AppError::Unauthorized("Authentication required".to_string()))?;

        match validate_session_token(&state.db, &raw_token).await? {
            Some(token_hash) => {
                let (identity, restricted) =
                    super::identity::lookup_scoped(state, token_hash.clone()).await?;
                let path = parts
                    .extensions
                    .get::<axum::extract::OriginalUri>()
                    .map_or(parts.uri.path(), |uri| uri.0.path());
                if restricted
                    && !path.starts_with("/api/v1/workspaces/")
                    && path != "/api/v1/workspaces"
                    && path != "/api/v1/iam"
                    && !path.starts_with("/api/v1/iam/")
                    && !matches!(
                        path,
                        "/api/v1/auth/logout" | "/api/v1/auth/activity" | "/api/v1/auth/methods"
                    )
                {
                    return Err(crate::api::workspaces::denied());
                }
                Ok(Self {
                    identity,
                    token_hash,
                })
            }
            None => Err(AppError::Unauthorized(
                "Session expired or invalid".to_string(),
            )),
        }
    }
}

/// Extractor requiring both a valid HttpOnly session AND an unlocked Vault.
#[derive(Debug, Clone)]
pub struct UnlockedAuth {
    pub session: AuthSession,
}

impl FromRequestParts<AppState> for UnlockedAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = AuthSession::from_request_parts(parts, state).await?;
        session.identity.admin()?;
        if !session.identity.unlocked(state).await {
            return Err(AppError::VaultLocked);
        }
        if parts.method == axum::http::Method::GET {
            state.vault.ensure_unlocked().await?;
        } else {
            state.vault.record_activity().await?;
        }
        Ok(Self { session })
    }
}

// Attach to long-lived websocket handlers so grants cannot survive expiry or a new unlock epoch.
impl UnlockedAuth {
    pub async fn expired(&self, st: &AppState) {
        loop {
            if !self.session.identity.unlocked(st).await {
                return;
            }
            let Ok(Some(s)) = st.db.get_session(self.session.token_hash.clone()).await else {
                return;
            };
            if !DateTime::parse_from_rfc3339(&s.expires_at).is_ok_and(|t| t > Utc::now()) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    }
}
