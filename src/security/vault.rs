use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use rand::Rng;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::db::Database;
use crate::db::models::VaultMeta;
use crate::error::{AppError, AppResult};

const CIPHERTEXT_PREFIX: &str = "v1:";
const CANARY_PLAINTEXT: &str = "aegis-ssh-vault-canary-v1";
const CANARY_AAD: &[u8] = b"vault:canary";

struct UnlockedState {
    epoch: String,
    key: Zeroizing<[u8; 32]>,
    unlocked_at: Instant,
    last_activity: Instant,
}

impl Drop for UnlockedState {
    fn drop(&mut self) {
        // Explicit safety belt; Zeroizing<[u8; 32]> already zeroizes on drop.
        zeroize::Zeroize::zeroize(&mut *self.key);
    }
}

pub struct VaultManager {
    idle_timeout: Duration,
    inner: RwLock<Option<UnlockedState>>,
    pub(crate) grant: Option<Box<super::unattended::Grant>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VaultRuntimeStatus {
    pub unlocked: bool,
    pub idle_timeout_secs: u64,
    pub seconds_until_auto_lock: Option<u64>,
}

impl VaultManager {
    pub fn new(idle_timeout_secs: u64) -> Self {
        Self {
            grant: None,
            idle_timeout: Duration::from_secs(idle_timeout_secs),
            inner: RwLock::new(None),
        }
    }

    pub(crate) async fn epoch(&self) -> Option<String> {
        self.evict_if_idle().await;
        if let Some(g) = &self.grant
            && !g.active().await
        {
            return None;
        }
        self.inner.read().await.as_ref().map(|s| s.epoch.clone())
    }

    pub(crate) fn delegated(key: Zeroizing<[u8; 32]>, grant: super::unattended::Grant) -> Self {
        let mut vault = Self::service(key);
        vault
            .inner
            .get_mut()
            .as_mut()
            .unwrap()
            .epoch
            .clone_from(&grant.epoch);
        vault.grant = Some(Box::new(grant));
        vault
    }

    pub(crate) fn service(key: Zeroizing<[u8; 32]>) -> Self {
        Self::service_with_epoch(key, String::new())
    }

    pub(crate) fn service_with_epoch(key: Zeroizing<[u8; 32]>, epoch: String) -> Self {
        Self {
            grant: None,
            idle_timeout: Duration::MAX,
            inner: RwLock::new(Some(UnlockedState {
                epoch,
                key,
                unlocked_at: Instant::now(),
                last_activity: Instant::now(),
            })),
        }
    }

    pub(crate) fn argon2_instance() -> AppResult<Argon2<'static>> {
        // OWASP Argon2id baseline (19 MiB memory, 2 iterations, 1 lane, 32-byte key).
        let params = Params::new(19_456, 2, 1, Some(32))
            .map_err(|e| AppError::Internal(format!("argon2 params error: {e}")))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    pub async fn status(&self) -> VaultRuntimeStatus {
        self.evict_if_idle().await;
        let guard = self.inner.read().await;
        match guard.as_ref() {
            Some(state) => {
                let elapsed = state.last_activity.elapsed();
                let remaining = self.idle_timeout.saturating_sub(elapsed).as_secs();
                VaultRuntimeStatus {
                    unlocked: true,
                    idle_timeout_secs: self.idle_timeout.as_secs(),
                    seconds_until_auto_lock: Some(remaining),
                }
            }
            None => VaultRuntimeStatus {
                unlocked: false,
                idle_timeout_secs: self.idle_timeout.as_secs(),
                seconds_until_auto_lock: None,
            },
        }
    }

    /// Checks whether the vault exceeded its idle timeout and wipes the in-memory key if so.
    pub async fn evict_if_idle(&self) -> bool {
        let expired = {
            let guard = self.inner.read().await;
            guard
                .as_ref()
                .map(|s| s.last_activity.elapsed() >= self.idle_timeout)
                .unwrap_or(false)
        };
        if expired {
            let mut guard = self.inner.write().await;
            if let Some(s) = guard.as_ref()
                && s.last_activity.elapsed() >= self.idle_timeout
            {
                *guard = None;
                tracing::info!("vault auto-locked due to inactivity; in-memory key zeroized");
                return true;
            }
        }
        false
    }

    pub async fn lock(&self) {
        let mut guard = self.inner.write().await;
        if guard.is_some() {
            *guard = None;
            tracing::info!("vault manually locked; in-memory key zeroized");
        }
    }

    pub async fn is_unlocked(&self) -> bool {
        self.evict_if_idle().await;
        self.epoch().await.is_some()
    }

    // Background metric polling and credential reads must not renew the idle deadline.
    pub async fn ensure_unlocked(&self) -> AppResult<()> {
        if self.is_unlocked().await {
            Ok(())
        } else {
            Err(AppError::VaultLocked)
        }
    }

    pub async fn record_activity(&self) -> AppResult<()> {
        self.evict_if_idle().await;
        let mut guard = self.inner.write().await;
        match guard.as_mut() {
            Some(state) => {
                state.last_activity = Instant::now();
                Ok(())
            }
            None => Err(AppError::VaultLocked),
        }
    }

    pub async fn setup(&self, db: &Database, master_password: Zeroizing<String>) -> AppResult<()> {
        if master_password.len() < 8 {
            return Err(AppError::BadRequest(
                "Master password must be at least 8 characters".to_string(),
            ));
        }

        if db.get_vault_meta().await?.is_some() {
            return Err(AppError::VaultAlreadyInitialized);
        }

        let (password_hash, kdf_salt_b64, canary_ciphertext, derived_key) =
            tokio::task::spawn_blocking(move || -> AppResult<_> {
                let argon2 = Self::argon2_instance()?;
                let password_hash = argon2
                    .hash_password(master_password.as_bytes())
                    .map_err(|e| AppError::Internal(format!("password hashing failed: {e}")))?
                    .to_string();

                let mut salt = [0u8; 32];
                rand::rng().fill_bytes(&mut salt);

                let mut key = Zeroizing::new([0u8; 32]);
                argon2
                    .hash_password_into(master_password.as_bytes(), &salt, key.as_mut())
                    .map_err(|e| AppError::Internal(format!("key derivation failed: {e}")))?;

                let canary_ciphertext = encrypt_with_key(&key, CANARY_AAD, CANARY_PLAINTEXT)?;
                let salt_b64 = B64.encode(salt);
                Ok((password_hash, salt_b64, canary_ciphertext, key))
            })
            .await
            .map_err(|e| AppError::Internal(format!("vault setup worker error: {e}")))??;

        let now = Utc::now().to_rfc3339();
        db.insert_vault_meta(VaultMeta {
            password_hash,
            kdf_salt: kdf_salt_b64,
            canary_ciphertext,
            created_at: now.clone(),
            updated_at: now,
        })
        .await?;

        let mut guard = self.inner.write().await;
        let now_instant = Instant::now();
        *guard = Some(UnlockedState {
            epoch: guard
                .as_ref()
                .map(|s| s.epoch.clone())
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            key: derived_key,
            unlocked_at: now_instant,
            last_activity: now_instant,
        });
        Ok(())
    }

    pub async fn verify_and_unlock(
        &self,
        db: &Database,
        master_password: Zeroizing<String>,
    ) -> AppResult<()> {
        let meta = db
            .get_vault_meta()
            .await?
            .ok_or(AppError::VaultNotInitialized)?;

        let derived_key = tokio::task::spawn_blocking(move || -> AppResult<Zeroizing<[u8; 32]>> {
            let parsed_hash = PasswordHash::new(&meta.password_hash)
                .map_err(|e| AppError::Internal(format!("corrupt password hash in db: {e}")))?;
            Argon2::default()
                .verify_password(master_password.as_bytes(), &parsed_hash)
                .map_err(|_| AppError::Unauthorized("Invalid master password".to_string()))?;

            let salt = B64
                .decode(meta.kdf_salt.as_bytes())
                .map_err(|e| AppError::Internal(format!("corrupt kdf salt in db: {e}")))?;

            let argon2 = Self::argon2_instance()?;
            let mut key = Zeroizing::new([0u8; 32]);
            argon2
                .hash_password_into(master_password.as_bytes(), &salt, key.as_mut())
                .map_err(|e| AppError::Internal(format!("key derivation failed: {e}")))?;

            let canary = decrypt_with_key(&key, CANARY_AAD, &meta.canary_ciphertext)
                .map_err(|_| AppError::Unauthorized("Vault key verification failed".to_string()))?;
            if canary.as_str() != CANARY_PLAINTEXT {
                return Err(AppError::Unauthorized("Vault canary mismatch".to_string()));
            }
            Ok(key)
        })
        .await
        .map_err(|e| AppError::Internal(format!("vault unlock worker error: {e}")))??;

        let mut guard = self.inner.write().await;
        let now = Instant::now();
        *guard = Some(UnlockedState {
            epoch: guard
                .as_ref()
                .map(|s| s.epoch.clone())
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            key: derived_key,
            unlocked_at: now,
            last_activity: now,
        });
        Ok(())
    }

    pub async fn encrypt(&self, aad: &[u8], plaintext: &str) -> AppResult<String> {
        self.evict_if_idle().await;
        let mut guard = self.inner.write().await;
        let state = guard.as_mut().ok_or(AppError::VaultLocked)?;
        state.last_activity = Instant::now();
        encrypt_with_key(&state.key, aad, plaintext)
    }

    /// A background job or API token is not an interactive session. Never
    /// extend the idle deadline when writing its encrypted records.
    pub(crate) async fn encrypt_background(
        &self,
        aad: &[u8],
        plaintext: &str,
    ) -> AppResult<String> {
        self.evict_if_idle().await;
        let guard = self.inner.read().await;
        let state = guard.as_ref().ok_or(AppError::VaultLocked)?;
        encrypt_with_key(&state.key, aad, plaintext)
    }

    pub async fn decrypt(&self, aad: &[u8], encoded: &str) -> AppResult<Zeroizing<String>> {
        self.evict_if_idle().await;
        let guard = self.inner.read().await;
        let state = guard.as_ref().ok_or(AppError::VaultLocked)?;
        if let Some(grant) = &self.grant
            && aad.starts_with(b"host:")
        {
            return grant.decrypt(aad, encoded).await;
        }
        decrypt_with_key(&state.key, aad, encoded)
    }

    pub(crate) async fn copy_key(&self) -> AppResult<Zeroizing<[u8; 32]>> {
        self.evict_if_idle().await;
        self.inner
            .read()
            .await
            .as_ref()
            .map(|s| s.key.clone())
            .ok_or(AppError::VaultLocked)
    }
    pub(crate) async fn activate(&self, db: &Database, key: Zeroizing<[u8; 32]>) -> AppResult<()> {
        self.activate_after(db, key, |_| async { Ok(()) }).await
    }

    /// Assign an epoch only after the transaction that grants access succeeds.
    /// The transaction must not re-enter this vault while holding the write guard.
    pub(crate) async fn activate_after<F, Fut>(
        &self,
        db: &Database,
        key: Zeroizing<[u8; 32]>,
        grant: F,
    ) -> AppResult<()>
    where
        F: FnOnce(String) -> Fut,
        Fut: std::future::Future<Output = AppResult<()>>,
    {
        let meta = db
            .get_vault_meta()
            .await?
            .ok_or(AppError::VaultNotInitialized)?;
        if decrypt_with_key(&key, CANARY_AAD, &meta.canary_ciphertext)?.as_str() != CANARY_PLAINTEXT
        {
            return Err(AppError::VaultLocked);
        }
        self.evict_if_idle().await;
        let mut guard = self.inner.write().await;
        let now = Instant::now();
        let epoch = guard
            .as_ref()
            .map(|s| s.epoch.clone())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        grant(epoch.clone()).await?;
        *guard = Some(UnlockedState {
            epoch,
            key,
            unlocked_at: now,
            last_activity: now,
        });
        Ok(())
    }

    pub async fn unlocked_duration_secs(&self) -> Option<u64> {
        self.inner
            .read()
            .await
            .as_ref()
            .map(|s| s.unlocked_at.elapsed().as_secs())
    }
}

pub(super) fn encrypt_with_key(key: &[u8; 32], aad: &[u8], plaintext: &str) -> AppResult<String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| AppError::Internal(format!("cipher init error: {e}")))?;
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad,
            },
        )
        .map_err(|e| AppError::Internal(format!("vault encryption error: {e}")))?;

    let mut combined = Vec::with_capacity(12 + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Ok(format!("{CIPHERTEXT_PREFIX}{}", B64.encode(&combined)))
}

pub(super) fn decrypt_with_key(
    key: &[u8; 32],
    aad: &[u8],
    encoded: &str,
) -> AppResult<Zeroizing<String>> {
    let b64_payload = encoded
        .strip_prefix(CIPHERTEXT_PREFIX)
        .ok_or_else(|| AppError::Internal("unsupported ciphertext version".to_string()))?;
    let raw = B64
        .decode(b64_payload.as_bytes())
        .map_err(|_| AppError::Internal("corrupt ciphertext encoding".to_string()))?;
    if raw.len() < 12 + 16 {
        return Err(AppError::Internal("ciphertext too short".to_string()));
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&raw[..12]);
    let nonce = Nonce::from(nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| AppError::Internal(format!("cipher init error: {e}")))?;
    let mut plaintext_bytes = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &raw[12..],
                    aad,
                },
            )
            .map_err(|_| {
                AppError::Internal("vault decryption failed (tampered or wrong key)".to_string())
            })?,
    );

    let text = String::from_utf8(std::mem::take(&mut *plaintext_bytes))
        .map_err(|_| AppError::Internal("decrypted secret is not valid utf-8".to_string()))?;
    Ok(Zeroizing::new(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vault_roundtrip_aad_and_lock() {
        let db = Database::open_in_memory().unwrap();
        let vault = VaultManager::new(60);

        assert!(!vault.is_unlocked().await);
        vault
            .setup(&db, Zeroizing::new("super-secret-master-pass".to_string()))
            .await
            .unwrap();
        assert!(vault.is_unlocked().await);

        let ct = vault
            .encrypt(b"host:1:password", "my-ssh-pass")
            .await
            .unwrap();
        assert!(ct.starts_with("v1:"));
        assert!(!ct.contains("my-ssh-pass"));

        let pt = vault.decrypt(b"host:1:password", &ct).await.unwrap();
        assert_eq!(pt.as_str(), "my-ssh-pass");

        // Wrong AAD must fail authentication tag check.
        assert!(vault.decrypt(b"host:2:password", &ct).await.is_err());

        // Lock clears key in memory.
        vault.lock().await;
        assert!(!vault.is_unlocked().await);
        assert!(matches!(
            vault.decrypt(b"host:1:password", &ct).await,
            Err(AppError::VaultLocked)
        ));

        // Wrong password fails unlock.
        assert!(matches!(
            vault
                .verify_and_unlock(&db, Zeroizing::new("wrong-password".to_string()))
                .await,
            Err(AppError::Unauthorized(_))
        ));

        // Correct password unlocks again and decrypts existing ciphertext.
        vault
            .verify_and_unlock(&db, Zeroizing::new("super-secret-master-pass".to_string()))
            .await
            .unwrap();
        let pt2 = vault.decrypt(b"host:1:password", &ct).await.unwrap();
        assert_eq!(pt2.as_str(), "my-ssh-pass");
    }

    #[tokio::test]
    async fn vault_idle_timeout_auto_locks() {
        let db = Database::open_in_memory().unwrap();
        let vault = VaultManager {
            grant: None,
            idle_timeout: Duration::from_millis(40),
            inner: RwLock::new(None),
        };
        vault
            .setup(&db, Zeroizing::new("another-strong-pass".to_string()))
            .await
            .unwrap();
        assert!(vault.is_unlocked().await);

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(!vault.is_unlocked().await);
        assert!(matches!(
            vault.ensure_unlocked().await,
            Err(AppError::VaultLocked)
        ));
    }
}
