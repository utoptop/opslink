//! API-key-scoped SSH delegation. No Web password, master key or login session
//! is saved. A server operator must mount a separate credential outside /data;
//! a logged-in administrator must independently consent for each host and key.
use crate::{
    config,
    db::{Database, models::HostRecord},
    error::{AppError, AppResult},
    security::{
        auth::UnlockedAuth,
        vault::{VaultManager, decrypt_with_key},
    },
    ssh::SshPool,
    state::AppState,
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroizing;
pub(crate) type Secret = Zeroizing<[u8; 32]>;

const COLLECTION: &str = "@collector";
fn locked() -> AppError {
    AppError::VaultLocked
}
pub(crate) fn manual_mode_locked() -> AppError {
    AppError::Structured {
        status: StatusCode::LOCKED,
        code: "VAULT_LOCKED".into(),
        message: "Vault is locked and this key is configured for manual-unlock mode only.".into(),
        details: json!({"reason": "manual_mode_vault_locked", "run_mode": "manual"}),
    }
}
pub(crate) fn readiness_detail(configured: bool, ready: bool) -> Option<String> {
    if ready {
        None
    } else if configured {
        Some("Server [unattended] is enabled, but key_file is missing, inside /data, not 32 random bytes, or lacks 0400/0600 permissions.".into())
    } else {
        Some("Server [unattended] mode is not enabled in opslink.toml.".into())
    }
}
pub(crate) async fn check_readiness(st: &AppState) -> (bool, bool, Option<String>) {
    let cfg = configured();
    let ready = cfg && root(st).await.is_ok();
    let reason = readiness_detail(cfg, ready);
    (cfg, ready, reason)
}
fn denied() -> AppError {
    AppError::Structured {
        status: StatusCode::FORBIDDEN,
        code: "SSH_GRANT".into(),
        message: "Client or SSH host is outside this authorization".into(),
        details: Value::Null,
    }
}
fn stale() -> AppError {
    AppError::Conflict("SSH authorization changed. Refresh and verify the host.".into())
}
#[cfg(test)]
static TEST_KEY_FILE: std::sync::RwLock<Option<PathBuf>> = std::sync::RwLock::new(None);
#[cfg(test)]
static TEST_KEY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
pub(crate) struct TestKeyFileGuard(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);

#[cfg(test)]
impl Drop for TestKeyFileGuard {
    fn drop(&mut self) {
        *TEST_KEY_FILE.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

#[cfg(test)]
pub(crate) async fn lock_test_key_file(path: PathBuf) -> TestKeyFileGuard {
    let guard = TEST_KEY_LOCK.lock().await;
    *TEST_KEY_FILE.write().unwrap_or_else(|e| e.into_inner()) = Some(path);
    TestKeyFileGuard(guard)
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn set_test_key_file(path: Option<PathBuf>) {
    *TEST_KEY_FILE.write().unwrap_or_else(|e| e.into_inner()) = path;
}

pub(crate) fn configured() -> bool {
    #[cfg(test)]
    if TEST_KEY_FILE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .is_some()
    {
        return true;
    }
    config::file_loaded() && config::value("OPSLINK_UNATTENDED_ENABLED").as_deref() == Ok("true")
}

#[cfg(unix)]
fn read_secret(file: &FsPath, data: &FsPath) -> std::io::Result<Secret> {
    use std::{
        fs,
        io::{self, Read},
        os::unix::fs::MetadataExt,
    };
    let invalid = || io::Error::from(io::ErrorKind::PermissionDenied);
    let before = fs::symlink_metadata(file)?;
    if !file.is_absolute()
        || !before.is_file()
        || before.len() != 32
        || before.nlink() != 1
        || !matches!(before.mode() & 0o7777, 0o400 | 0o600)
        || file.canonicalize()?.starts_with(data.canonicalize()?)
    {
        return Err(invalid());
    }
    let mut f = fs::File::open(file)?;
    let after = f.metadata()?;
    if (before.dev(), before.ino(), before.mode(), before.len())
        != (after.dev(), after.ino(), after.mode(), after.len())
    {
        return Err(invalid());
    }
    let mut secret = Zeroizing::new([0; 32]);
    f.read_exact(&mut *secret)?;
    if secret.iter().all(|b| *b == secret[0]) {
        return Err(invalid());
    }
    Ok(secret)
}
#[cfg(not(unix))]
fn read_secret(_: &FsPath, _: &FsPath) -> std::io::Result<Secret> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}
pub(crate) async fn root(st: &AppState) -> AppResult<Secret> {
    if !configured() {
        return Err(locked());
    }
    #[cfg(test)]
    let test_file = TEST_KEY_FILE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    #[cfg(test)]
    let file = match test_file {
        Some(p) => p,
        None => PathBuf::from(config::value("OPSLINK_UNATTENDED_KEY_FILE").map_err(|_| locked())?),
    };
    #[cfg(not(test))]
    let file = PathBuf::from(config::value("OPSLINK_UNATTENDED_KEY_FILE").map_err(|_| locked())?);
    let data = st.config.data_dir.clone();
    tokio::task::spawn_blocking(move || read_secret(&file, &data))
        .await
        .map_err(|_| locked())?
        .map_err(|_| locked())
}

fn derive(root: &Secret, info: &str) -> AppResult<Secret> {
    use ring::hkdf::{HKDF_SHA256, Salt};
    let mut out = Zeroizing::new([0u8; 32]);
    Salt::new(HKDF_SHA256, b"OpsLink.unattended.v1")
        .extract(&**root)
        .expand(&[info.as_bytes()], HKDF_SHA256)
        .map_err(|_| locked())?
        .fill(&mut *out)
        .map_err(|_| locked())?;
    Ok(out)
}

pub(crate) fn host_binding(key: &str, h: &HostRecord, fp: &str) -> String {
    binding(key, h, fp)
}

pub(crate) struct SealedGrant {
    pub generation: String,
    pub epoch: String,
    pub binding: String,
    pub sealed: String,
}

pub(crate) async fn seal_host_grant(
    st: &AppState,
    kid: &str,
    h: &HostRecord,
    fp: &str,
) -> AppResult<SealedGrant> {
    let s = seal(st, kid, h, fp).await?;
    Ok(SealedGrant {
        generation: s.generation,
        epoch: s.epoch,
        binding: s.binding,
        sealed: s.sealed,
    })
}

pub(crate) fn cloud_grant_binding(
    key_kind: &str,
    key_id: &str,
    workspace_id: &str,
    owner_ws: &str,
    account_id: &str,
    aad: &str,
    encrypted: &str,
) -> String {
    let raw = json!([
        "opslink-cloud-key-grant-v1",
        key_kind,
        key_id,
        workspace_id,
        owner_ws,
        account_id,
        aad,
        encrypted
    ]);
    blake3::hash(raw.to_string().as_bytes())
        .to_hex()
        .to_string()
}

pub(crate) async fn seal_cloud_grant(
    st: &AppState,
    key_kind: &str,
    key_id: &str,
    workspace_id: &str,
    owner_ws: &str,
    account_id: &str,
    aad: &str,
    encrypted: &str,
    plain_json: &str,
) -> AppResult<SealedGrant> {
    let b = cloud_grant_binding(
        key_kind,
        key_id,
        workspace_id,
        owner_ws,
        account_id,
        aad,
        encrypted,
    );
    let generation = Uuid::new_v4().to_string();
    let info = format!("cloud-key-grant:{key_kind}:{key_id}:{owner_ws}:{account_id}:{b}:{generation}");
    let secret = derive(&root(st).await?, &info)?;
    let sealed = VaultManager::service(secret)
        .encrypt(aad.as_bytes(), plain_json)
        .await?;
    Ok(SealedGrant {
        generation,
        epoch: format!("svc-cloud-{}", Uuid::new_v4()),
        binding: b,
        sealed,
    })
}

pub(crate) async fn open_cloud_grant(
    st: &AppState,
    key_kind: &str,
    key_id: &str,
    workspace_id: &str,
    owner_ws: &str,
    account_id: &str,
    aad: &str,
    encrypted: &str,
    generation: &str,
    saved_binding: &str,
    sealed: &str,
) -> AppResult<Zeroizing<String>> {
    let expected = cloud_grant_binding(
        key_kind,
        key_id,
        workspace_id,
        owner_ws,
        account_id,
        aad,
        encrypted,
    );
    if expected != saved_binding {
        return Err(locked());
    }
    let info = format!(
        "cloud-key-grant:{key_kind}:{key_id}:{owner_ws}:{account_id}:{expected}:{generation}"
    );
    let secret = derive(&root(st).await?, &info)?;
    decrypt_with_key(&secret, aad.as_bytes(), sealed).map_err(|_| locked())
}

pub(crate) fn github_grant_binding(
    key_kind: &str,
    key_id: &str,
    account_id: &str,
    aad: &str,
    encrypted: &str,
    app_fingerprint: &str,
) -> String {
    let raw = json!([
        "opslink-github-key-grant-v1",
        key_kind,
        key_id,
        account_id,
        aad,
        encrypted,
        app_fingerprint
    ]);
    blake3::hash(raw.to_string().as_bytes())
        .to_hex()
        .to_string()
}

pub(crate) async fn seal_github_grant(
    st: &AppState,
    key_kind: &str,
    key_id: &str,
    account_id: &str,
    aad: &str,
    encrypted: &str,
    app_fingerprint: &str,
    plain_json: &str,
) -> AppResult<SealedGrant> {
    let b = github_grant_binding(
        key_kind,
        key_id,
        account_id,
        aad,
        encrypted,
        app_fingerprint,
    );
    let generation = Uuid::new_v4().to_string();
    let info = format!("github-key-grant:{key_kind}:{key_id}:{account_id}:{b}:{generation}");
    let secret = derive(&root(st).await?, &info)?;
    let sealed = VaultManager::service(secret)
        .encrypt(aad.as_bytes(), plain_json)
        .await?;
    Ok(SealedGrant {
        generation,
        epoch: format!("svc-gh-{}", Uuid::new_v4()),
        binding: b,
        sealed,
    })
}

pub(crate) async fn open_github_grant(
    st: &AppState,
    key_kind: &str,
    key_id: &str,
    account_id: &str,
    aad: &str,
    encrypted: &str,
    app_fingerprint: &str,
    generation: &str,
    saved_binding: &str,
    sealed: &str,
) -> AppResult<Zeroizing<String>> {
    let expected = github_grant_binding(
        key_kind,
        key_id,
        account_id,
        aad,
        encrypted,
        app_fingerprint,
    );
    if expected != saved_binding {
        return Err(locked());
    }
    let info = format!("github-key-grant:{key_kind}:{key_id}:{account_id}:{expected}:{generation}");
    let secret = derive(&root(st).await?, &info)?;
    decrypt_with_key(&secret, aad.as_bytes(), sealed).map_err(|_| locked())
}

fn binding(key: &str, h: &HostRecord, fp: &str) -> String {
    let raw = json!([
        key,
        h.id,
        h.hostname,
        h.port,
        h.username,
        h.auth_type,
        h.jump_host_id,
        fp,
        h.encrypted_password,
        h.encrypted_private_key,
        h.encrypted_passphrase
    ]);
    blake3::hash(raw.to_string().as_bytes())
        .to_hex()
        .to_string()
}
fn fields(h: &HostRecord) -> [(&'static str, Option<&str>); 3] {
    [
        ("password", h.encrypted_password.as_deref()),
        ("private_key", h.encrypted_private_key.as_deref()),
        ("passphrase", h.encrypted_passphrase.as_deref()),
    ]
}

// This capability cannot decrypt Web ciphertext. The ordinary SSH path supplies
// the saved ciphertext as a lookup key only. Its hash, the target and the pin
// must all still match the administrator's enrollment.
pub(crate) struct Grant {
    db: Database,
    key: String,
    host: String,
    fingerprint: String,
    binding: String,
    pub(crate) epoch: String,
    credential_key: Secret,
    fields: HashMap<String, (blake3::Hash, String)>,
}
impl Grant {
    pub(crate) async fn active(&self) -> bool {
        if self.key == COLLECTION {
            let id = self.host.clone();
            let epoch = self.epoch.clone();
            return self.db.with_conn(move |c| Ok(c.query_row(
                "SELECT EXISTS(SELECT 1 FROM monitor_ssh_grants g JOIN users u ON u.username=g.owner
                 WHERE g.host_id=? AND g.epoch=? AND g.locked=0 AND u.role='admin' AND u.disabled=0)",
                params![id, epoch], |r|r.get(0))?)).await.unwrap_or(false);
        }
        let params = (self.key.clone(), self.host.clone(), self.epoch.clone());
        self.db.with_conn(move|c|Ok(c.query_row(
            "SELECT EXISTS(SELECT 1 FROM client_ssh_grants g JOIN client_keys k ON k.id=g.key_id JOIN users u ON u.username=k.owner
            WHERE g.key_id=? AND g.host_id=? AND g.epoch=? AND g.locked=0 AND k.revoked IS NULL AND k.expires>unixepoch() AND NOT EXISTS(SELECT 1 FROM client_access a WHERE a.key_id=k.id AND a.disabled=1) AND u.disabled=0 AND u.role='admin')",
            params,|r|r.get::<_,bool>(0))?)).await.unwrap_or(false)
    }
    pub(crate) fn pin(&self, h: &HostRecord) -> AppResult<&str> {
        if self.host != h.id
            || h.jump_host_id.is_some()
            || binding(&self.key, h, &self.fingerprint) != self.binding
        {
            return Err(locked());
        }
        Ok(&self.fingerprint)
    }
    pub(crate) async fn decrypt(&self, aad: &[u8], saved: &str) -> AppResult<Zeroizing<String>> {
        let field = std::str::from_utf8(aad).map_err(|_| locked())?;
        let (expected, cipher) = self.fields.get(field).ok_or_else(locked)?;
        if blake3::hash(saved.as_bytes()) != *expected || !self.active().await {
            return Err(locked());
        }
        decrypt_with_key(&self.credential_key, aad, cipher).map_err(|_| locked())
    }
}

struct Entry {
    pool: Arc<SshPool>,
    epoch: String,
    touched: Instant,
}
#[derive(Default)]
pub(crate) struct Pools(Mutex<HashMap<(String, String), Entry>>);
impl Pools {
    async fn get(&self, k: &str, h: &str, epoch: &str) -> AppResult<Arc<SshPool>> {
        let mut m = self.0.lock().await;
        let key = (k.into(), h.into());
        if let Some(entry) = m.get_mut(&key)
            && entry.epoch == epoch
        {
            entry.touched = Instant::now();
            return Ok(entry.pool.clone());
        }
        if m.len() >= 64 && !m.contains_key(&key) {
            if let Some(id) = m
                .iter()
                .filter(|(_, e)| Arc::strong_count(&e.pool) == 1)
                .min_by_key(|(_, e)| e.touched)
                .map(|(id, _)| id.clone())
            {
                m.remove(&id);
            } else {
                return Err(AppError::Structured {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    code: "SSH_BUSY".into(),
                    message: "SSH connection limit reached".into(),
                    details: Value::Null,
                });
            }
        }
        let pool = Arc::new(SshPool::strict());
        let old = m.insert(
            key,
            Entry {
                pool: pool.clone(),
                epoch: epoch.to_owned(),
                touched: Instant::now(),
            },
        );
        drop(m);
        if let Some(e) = old {
            e.pool.invalidate().await;
        }
        Ok(pool)
    }
    async fn remove(&self, predicate: impl Fn(&str, &str, &Entry) -> bool) {
        let victims = {
            let mut m = self.0.lock().await;
            let ids = m
                .iter()
                .filter(|((k, h), e)| predicate(k, h, e))
                .map(|(id, _)| id.clone())
                .collect::<Vec<_>>();
            ids.into_iter()
                .filter_map(|id| m.remove(&id))
                .collect::<Vec<_>>()
        };
        for e in victims {
            e.pool.invalidate().await;
        }
    }
    pub(crate) async fn revoke(&self, k: &str) {
        self.remove(|id, _, _| id == k).await;
    }
}
pub async fn housekeeping(st: &AppState) {
    let web = st.vault.epoch().await;
    st.unattended
        .remove(|_, _, e| {
            (!e.epoch.starts_with("svc-") && web.as_ref() != Some(&e.epoch))
                || e.touched.elapsed() > Duration::from_secs(180) && Arc::strong_count(&e.pool) == 1
        })
        .await;
    st.ssh_pool.reap().await;
}

#[derive(Clone)]
struct Saved {
    generation: String,
    epoch: String,
    binding: String,
    sealed: String,
    locked: bool,
}
fn load(
    c: &Connection,
    k: &str,
    h: &str,
    owner: Option<&str>,
) -> AppResult<(Option<String>, Option<Saved>)> {
    if k == COLLECTION {
        return c
            .query_row(
                "SELECT p.fingerprint,g.generation,g.epoch,g.binding,g.sealed,g.locked FROM hosts h
             LEFT JOIN known_hosts p ON p.hostname=h.hostname AND p.port=h.port
             LEFT JOIN monitor_ssh_grants g ON g.host_id=h.id WHERE h.id=?1",
                [h],
                |r| {
                    Ok((
                        r.get(0)?,
                        match r.get::<_, Option<String>>(1)? {
                            Some(generation) => Some(Saved {
                                generation,
                                epoch: r.get(2)?,
                                binding: r.get(3)?,
                                sealed: r.get(4)?,
                                locked: r.get(5)?,
                            }),
                            None => None,
                        },
                    ))
                },
            )
            .optional()?
            .ok_or_else(denied);
    }
    c.query_row("SELECT p.fingerprint,g.generation,g.epoch,g.binding,g.sealed,g.locked FROM client_targets t
        JOIN client_keys k ON k.id=t.key_id JOIN users u ON u.username=k.owner JOIN hosts h ON h.id=t.host_id
        LEFT JOIN known_hosts p ON p.hostname=h.hostname AND p.port=h.port
        LEFT JOIN client_ssh_grants g ON g.key_id=t.key_id AND g.host_id=t.host_id
        WHERE t.key_id=?1 AND t.host_id=?2 AND (?3 IS NULL OR k.owner=?3) AND u.role='admin'
            AND u.disabled=0 AND k.revoked IS NULL AND k.expires>unixepoch() AND NOT EXISTS(SELECT 1 FROM client_access a WHERE a.key_id=k.id AND a.disabled=1)",
        params![k,h,owner],|r|Ok((r.get(0)?,match r.get::<_,Option<String>>(1)?{
            Some(generation)=>Some(Saved{generation,epoch:r.get(2)?,binding:r.get(3)?,sealed:r.get(4)?,locked:r.get(5)?}),
            None=>None
        }))).optional()?.ok_or_else(denied)
}
fn keys(master: &Secret, b: &str, generation: &str) -> AppResult<(Secret, Secret)> {
    Ok((
        derive(master, &format!("credential:{b}:{generation}"))?,
        derive(master, &format!("requests:{b}"))?,
    ))
}
fn open_grant(
    st: &AppState,
    kid: &str,
    host: &HostRecord,
    fp: &str,
    master: &Secret,
    saved: Saved,
) -> AppResult<VaultManager> {
    let b = binding(kid, host, fp);
    if saved.locked || b != saved.binding || host.jump_host_id.is_some() {
        return Err(locked());
    }
    let (credential_key, request_key) = keys(master, &b, &saved.generation)?;
    let data = decrypt_with_key(&credential_key, b"grant", &saved.sealed).map_err(|_| locked())?;
    let secrets: HashMap<String, String> = serde_json::from_str(&data).map_err(|_| locked())?;
    let mut m = HashMap::new();
    for (field, saved) in fields(host) {
        if let Some(s) = saved {
            let aad = format!("host:{}:{field}", host.id);
            m.insert(
                aad,
                (
                    blake3::hash(s.as_bytes()),
                    secrets.get(field).ok_or_else(locked)?.clone(),
                ),
            );
        }
    }
    let grant = Grant {
        db: st.db.clone(),
        key: kid.into(),
        host: host.id.clone(),
        fingerprint: fp.into(),
        binding: b,
        epoch: saved.epoch,
        credential_key,
        fields: m,
    };
    Ok(VaultManager::delegated(request_key, grant))
}

/// Only use this clone in a validated client request. Never install this vault
/// in the server's shared state or authenticate browser/admin operations with it.
pub(crate) async fn scope(st: &AppState, kid: &str, h: &str) -> AppResult<AppState> {
    let (id, host) = (kid.to_owned(), h.to_owned());
    let (pin, saved, explicit_manual) = st
        .db
        .with_conn(move |c| {
            let (pin, saved) = load(c, &id, &host, None)?;
            let explicit_manual = if id == COLLECTION {
                false
            } else {
                c.query_row(
                    "SELECT run_mode='manual' FROM access_key_profiles WHERE key_kind='client' AND key_id=?",
                    [&id],
                    |r| r.get::<_, bool>(0),
                )
                .optional()?
                .unwrap_or(false)
            };
            Ok((pin, saved, explicit_manual))
        })
        .await?;
    let mut scoped = st.clone();
    if kid == COLLECTION && saved.is_none() {
        return Err(locked());
    }
    if explicit_manual {
        if st.vault.grant.is_some() {
            return Err(manual_mode_locked());
        }
        let Some(epoch) = scoped.vault.epoch().await else {
            return Err(manual_mode_locked());
        };
        scoped.ssh_pool = st.unattended.get(kid, h, &epoch).await?;
        return Ok(scoped);
    }
    if let Some(saved) = saved {
        if saved.locked {
            return Err(locked());
        }
        let host = st.db.get_host(h.into()).await?.ok_or_else(denied)?;
        scoped.vault = Arc::new(open_grant(
            st,
            kid,
            &host,
            pin.as_deref().ok_or_else(locked)?,
            &root(st).await?,
            saved,
        )?);
    } else if st.vault.grant.is_some() {
        return Err(locked());
    }
    let epoch = scoped.vault.epoch().await.ok_or_else(locked)?;
    scoped.ssh_pool = st.unattended.get(kid, h, &epoch).await?;
    Ok(scoped)
}
pub(crate) async fn verify(st: &AppState, kid: &str, h: &str, epoch: &str) -> AppResult<()> {
    if let Some(g) = &st.vault.grant
        && (g.key != kid || g.host != h)
    {
        return Err(denied());
    }
    if st.vault.epoch().await.as_deref() != Some(epoch) {
        return Err(locked());
    }
    let (id, host) = (kid.to_owned(), h.to_owned());
    let (_, saved) = st.db.with_conn(move |c| load(c, &id, &host, None)).await?;
    if saved.as_ref().map(|s| s.epoch.as_str()) != st.vault.grant.as_ref().map(|g| g.epoch.as_str())
        || saved.as_ref().is_some_and(|s| s.locked)
    {
        return Err(locked());
    }
    // A queued job can outlive removal or replacement of the mounted secret.
    if let Some(grant) = &st.vault.grant {
        let saved = saved.as_ref().ok_or_else(locked)?;
        let (current, _) = keys(&root(st).await?, &grant.binding, &saved.generation)?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            &current[..],
            &grant.credential_key[..],
        )) {
            return Err(locked());
        }
    }
    Ok(())
}

/// Isolated vault scope for unattended cloud write request/result envelopes.
/// Requires both an active API key with cloud scope and an explicitly delegated live cloud account
/// owned by or shared into `personal`. Cannot open Web vault or SSH host credentials.
pub(crate) async fn cloud_scope(
    st: &AppState,
    kid: &str,
    account_id: &str,
) -> AppResult<AppState> {
    let epoch = format!("svc-cloud:{account_id}");
    verify_cloud_db(st, kid, account_id).await?;
    let secret = derive(&root(st).await?, &format!("cloud-request:{kid}:{account_id}"))?;
    let mut scoped = st.clone();
    scoped.vault = Arc::new(VaultManager::service_with_epoch(secret, epoch));
    Ok(scoped)
}

pub(crate) async fn verify_cloud(
    st: &AppState,
    kid: &str,
    account_id: &str,
    epoch: &str,
) -> AppResult<()> {
    let expected = format!("svc-cloud:{account_id}");
    if epoch != expected {
        return Err(locked());
    }
    if st.vault.epoch().await.as_deref() != Some(epoch) {
        return Err(locked());
    }
    verify_cloud_db(st, kid, account_id).await?;
    let _ = root(st).await?;
    Ok(())
}

async fn verify_cloud_db(st: &AppState, kid: &str, account_id: &str) -> AppResult<()> {
    let key_id = kid.to_owned();
    let aid = account_id.to_owned();
    let (ok, manual_locked): (bool, bool) = st
        .db
        .with_conn(move |c| {
            let key_ok: bool = c.query_row(
                "SELECT EXISTS(SELECT 1 FROM client_keys k JOIN users u ON u.username=k.owner \
                 WHERE k.id=?1 AND u.role='admin' AND u.disabled=0 AND k.revoked IS NULL AND k.expires>unixepoch() \
                 AND NOT EXISTS(SELECT 1 FROM client_access a WHERE a.key_id=k.id AND a.disabled=1) \
                 AND EXISTS(SELECT 1 FROM json_each(k.scopes) WHERE value IN ('cloud.read','cloud.write')))",
                [&key_id],
                |r| r.get(0),
            )?;
            if !key_ok {
                return Ok((false, false));
            }
            let profile: Option<(String, String, String)> = c
                .query_row(
                    "SELECT workspace_id, run_mode, cloud_scope_mode FROM access_key_profiles WHERE key_kind='client' AND key_id=?1",
                    [&key_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((ws_id, run_mode, scope_mode)) = profile {
                if run_mode != "unattended" {
                    return Ok((false, true));
                }
                if scope_mode == "explicit" {
                    let grant_ok: bool = c.query_row(
                        "SELECT EXISTS( \
                            SELECT 1 FROM access_key_cloud_grants g \
                            JOIN ws_cloud_accounts a ON a.ws=g.owner_ws AND a.id=g.account_id \
                            WHERE g.key_kind='client' AND g.key_id=?1 AND g.account_id=?2 \
                            AND g.sealed IS NOT NULL AND a.enabled=1 AND (a.expires IS NULL OR a.expires>unixepoch()) \
                            AND (a.ws=?3 OR EXISTS( \
                                SELECT 1 FROM ws_cloud_shares s WHERE s.owner_ws=a.ws AND s.account_id=a.id AND s.target_ws=?3 \
                            )) \
                        )",
                        params![key_id, aid, ws_id],
                        |r| r.get(0),
                    )?;
                    return Ok((grant_ok, false));
                }
            }
            // Legacy pre-3.1.0 key without an Access Center profile: retain compatibility.
            let acct_ok: bool = c.query_row(
                "SELECT EXISTS( \
                    SELECT 1 FROM ws_cloud_accounts a \
                    WHERE a.id=?1 AND a.enabled=1 AND (a.expires IS NULL OR a.expires>unixepoch()) \
                    AND a.delegated IS NOT NULL AND ( \
                        a.ws='personal' OR EXISTS( \
                            SELECT 1 FROM ws_cloud_shares s WHERE s.owner_ws=a.ws AND s.account_id=a.id AND s.target_ws='personal' \
                        ) \
                    ) \
                )",
                [&aid],
                |r| r.get(0),
            )?;
            Ok((acct_ok, false))
        })
        .await?;
    if manual_locked {
        Err(manual_mode_locked())
    } else if ok {
        Ok(())
    } else {
        Err(locked())
    }
}

pub(crate) async fn collection_session(
    st: &AppState,
    id: &str,
) -> AppResult<Option<Arc<crate::ssh::ManagedSshSession>>> {
    let h = id.to_owned();
    if !st
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT EXISTS(SELECT 1 FROM monitor_ssh_grants WHERE host_id=?)",
                [h],
                |r| r.get::<_, bool>(0),
            )?)
        })
        .await?
    {
        return Ok(None);
    }
    let scoped = scope(st, COLLECTION, id).await?;
    let epoch = scoped.vault.epoch().await.ok_or_else(locked)?;
    let session = scoped
        .ssh_pool
        .get_or_connect(id, &scoped.db, &scoped.vault)
        .await?;
    verify(&scoped, COLLECTION, id, &epoch).await?;
    Ok(Some(session))
}

pub(crate) async fn collection_status(
    State(st): State<AppState>,
    auth: UnlockedAuth,
) -> AppResult<Json<Value>> {
    list(st, auth, COLLECTION.into()).await
}
pub(crate) async fn status(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    if id == COLLECTION {
        return Err(denied());
    }
    list(st, auth, id).await
}
async fn list(st: AppState, auth: UnlockedAuth, id: String) -> AppResult<Json<Value>> {
    let owner = auth.session.identity.username;
    let rows=st.db.with_conn(move|c|{
        let sql=if id==COLLECTION{
            "SELECT h.id,h.jump_host_id IS NOT NULL, EXISTS(SELECT 1 FROM agents WHERE host_id=h.id),
              EXISTS(SELECT 1 FROM collectors WHERE host_id=h.id),NULL FROM hosts h ORDER BY h.name"
        }else{
            if !c.query_row("SELECT EXISTS(SELECT 1 FROM client_keys WHERE id=? AND owner=? AND expires>unixepoch() AND revoked IS NULL AND NOT EXISTS(SELECT 1 FROM client_access a WHERE a.key_id=client_keys.id AND a.disabled=1))",params![id,owner],|r|r.get::<_,bool>(0))? {return Err(denied())}
            "SELECT h.id,h.jump_host_id IS NOT NULL,0,0,r.locked FROM client_targets t JOIN hosts h ON h.id=t.host_id
              LEFT JOIN client_result_grants r ON r.key_id=t.key_id AND r.host_id=t.host_id WHERE t.key_id=? ORDER BY h.name"
        };
        let mut q=c.prepare(sql)?;
        let mut rows=if id==COLLECTION{ q.query([])? }else{ q.query([&id])? };
        let mut items=Vec::new();
        while let Some(r)=rows.next()?{
            let h:String=r.get(0)?;
            let (fp,saved)=load(c,&id,&h,Some(&owner))?;
            let updated=if saved.is_none(){None}else if id==COLLECTION{
                Some(c.query_row("SELECT updated FROM monitor_ssh_grants WHERE host_id=?",[&h],|r|r.get::<_,i64>(0))?)
            }else{
                Some(c.query_row("SELECT updated FROM client_ssh_grants WHERE key_id=? AND host_id=?",params![id,h],|r|r.get::<_,i64>(0))?)
            };
            items.push((h,r.get::<_,bool>(1)?,r.get::<_,bool>(2)?,r.get::<_,bool>(3)?,r.get::<_,Option<bool>>(4)?,fp,saved,updated));
        }
        Ok(items)
    }).await?;
    let key = root(&st).await.ok();
    let mut hosts = Vec::new();
    for (host, jump, agent, collector, results, fp, saved, updated) in rows {
        let status = match &saved {
            _ if agent => "agent",
            _ if collector => "collector",
            _ if jump || fp.is_none() => "unavailable",
            None => "manual",
            Some(s) if s.locked => "locked",
            Some(s)
                if key.as_ref().is_some_and(|master| {
                    keys(master, &s.binding, &s.generation)
                        .is_ok_and(|(k, _)| decrypt_with_key(&k, b"grant", &s.sealed).is_ok())
                }) =>
            {
                "enabled"
            }
            _ => "unavailable",
        };
        let result_status = match results {
            Some(true) => "locked",
            Some(false) => "enabled",
            None => "manual",
        };
        hosts.push(json!({"host_id":host,"status":status,"result_status":result_status,"fingerprint":fp,"updated":updated,"jump":jump}));
    }
    Ok(Json(
        json!({"configured":configured(),"ready":key.is_some(),"hosts":hosts}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    host_id: String,
    #[serde(default)]
    fingerprint: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    #[serde(default)]
    host_id: String,
    #[serde(default)]
    targets: Vec<Target>,
    #[serde(default)]
    purpose: String,
    action: String,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    otp: String,
}
async fn seal(st: &AppState, kid: &str, h: &HostRecord, fp: &str) -> AppResult<Saved> {
    if h.jump_host_id.is_some() {
        return Err(AppError::BadRequest(
            "Only direct SSH hosts can be delegated".into(),
        ));
    }
    let b = binding(kid, h, fp);
    let generation = Uuid::new_v4().to_string();
    let (credential_key, _) = keys(&root(st).await?, &b, &generation)?;
    let service = VaultManager::service(credential_key);
    let mut secrets = HashMap::new();
    for (field, saved) in fields(h) {
        if let Some(saved) = saved {
            let aad = format!("host:{}:{field}", h.id);
            let plain = st.vault.decrypt(aad.as_bytes(), saved).await?;
            secrets.insert(field, service.encrypt(aad.as_bytes(), &plain).await?);
        }
    }
    if !secrets.contains_key(h.auth_type.as_str()) {
        return Err(AppError::BadRequest(
            "A saved SSH credential is required".into(),
        ));
    }
    let sealed = service
        .encrypt(b"grant", &serde_json::to_string(&secrets)?)
        .await?;
    Ok(Saved {
        generation,
        epoch: format!("svc-{}", Uuid::new_v4()),
        binding: b,
        sealed,
        locked: false,
    })
}

pub(crate) async fn collection_manage(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<Change>,
) -> AppResult<Json<Value>> {
    apply(st, auth, COLLECTION.into(), req).await
}
pub(crate) async fn manage(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Path(key): Path<String>,
    Json(req): Json<Change>,
) -> AppResult<Json<Value>> {
    if key == COLLECTION {
        return Err(denied());
    }
    apply(st, auth, key, req).await
}
#[derive(PartialEq)]
struct Revision {
    pin: Option<String>,
    epoch: Option<String>,
    locked: Option<bool>,
    stamp: String,
    version: i64,
}
fn revision(
    c: &Connection,
    k: &str,
    h: &str,
    owner: &str,
    result: bool,
    enable: bool,
) -> AppResult<(Revision, Option<Saved>)> {
    let (pin, saved) = load(c, k, h, Some(owner))?;
    let stamp = c.query_row("SELECT updated_at FROM hosts WHERE id=?", [h], |r| r.get(0))?;
    let version = if k == COLLECTION {
        if enable && c.query_row("SELECT EXISTS(SELECT 1 FROM agents WHERE host_id=? UNION ALL SELECT 1 FROM collectors WHERE host_id=?)",[h,h],|r|r.get::<_,bool>(0))? {return Err(stale())}
        0
    } else {
        if enable && c.query_row("SELECT EXISTS(SELECT 1 FROM client_previous WHERE key_id=? AND valid_until>unixepoch())",[k],|r|r.get::<_,bool>(0))?{return Err(stale())}
        let (v, eligible): (i64, bool) = c.query_row(
            "SELECT generation,EXISTS(SELECT 1 FROM json_each(scopes) WHERE value IN
            ('diagnose','operate','shell','files','containers','compose','network','logs','database')
            OR (? AND value IN ('deploy','terminal'))) FROM client_keys WHERE id=?",
            params![result, k],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if enable && !eligible {
            return Err(denied());
        }
        v
    };
    let state = if result {
        c.query_row(
            "SELECT grant_id,locked FROM client_result_grants WHERE key_id=? AND host_id=?",
            params![k, h],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)),
        )
        .optional()?
    } else {
        saved.as_ref().map(|s| (s.epoch.clone(), s.locked))
    };
    let (epoch, locked) = state.unzip();
    Ok((
        Revision {
            pin,
            epoch,
            locked,
            stamp,
            version,
        },
        saved,
    ))
}

// Recheck factors once. Pre-seal outside the writer lock, then revalidate the
// complete set and persist authorizations and audit records in one transaction.
async fn apply(
    st: AppState,
    auth: UnlockedAuth,
    key: String,
    req: Change,
) -> AppResult<Json<Value>> {
    let Change {
        host_id,
        mut targets,
        purpose,
        action,
        fingerprint,
        password,
        otp,
    } = req;
    let collect = key == COLLECTION;
    if !host_id.is_empty() && targets.is_empty() {
        targets.push(Target {
            host_id,
            fingerprint,
        })
    } else if !host_id.is_empty() || !fingerprint.is_empty() {
        return Err(stale());
    }
    let result = purpose == "result";
    targets.sort_by(|a, b| a.host_id.cmp(&b.host_id));
    if !(1..=50).contains(&targets.len())
        || targets.windows(2).any(|w| w[0].host_id == w[1].host_id)
        || !matches!(purpose.as_str(), "" | "result" | "execution")
        || (collect && !purpose.is_empty())
        || (result && action == "rotate")
    {
        return Err(AppError::BadRequest(
            "Invalid grant purpose or duplicate targets (1-50)".into(),
        ));
    }
    let was = auth.session.identity.grant.clone().ok_or_else(locked)?;
    let owner = auth.session.identity.username.clone();
    let enable = matches!(action.as_str(), "grant" | "rotate" | "unlock");
    let (k, who, op) = (key.clone(), owner.clone(), action.clone());
    let resolved = st
        .db
        .with_conn(move |c| {
            let mut entries = Vec::new();
            for t in targets {
                let (ver, saved) = revision(c, &k, &t.host_id, &who, result, enable)?;
                match (op.as_str(), ver.locked) {
                    ("grant", None)
                    | ("rotate" | "revoke", Some(_))
                    | ("unlock", Some(true))
                    | ("lock", Some(false)) => (),
                    _ => return Err(stale()),
                }
                if enable && (t.fingerprint.is_empty() || ver.pin.as_ref() != Some(&t.fingerprint))
                {
                    return Err(stale());
                }
                entries.push((t, ver, saved));
            }
            Ok(entries)
        })
        .await?;
    if enable {
        crate::api::auth::factors::recheck(&st, &auth.session, password, &otp).await?;
        root(&st).await?;
    }
    let mut changes = Vec::new();
    for (t, ver, saved) in resolved {
        let mut sealed = None;
        if enable && !result {
            let h = st
                .db
                .get_host(t.host_id.clone())
                .await?
                .ok_or_else(denied)?;
            if h.updated_at != ver.stamp {
                return Err(stale());
            }
            if action == "unlock" {
                let mut old = saved.ok_or_else(stale)?;
                old.locked = false;
                open_grant(&st, &key, &h, &t.fingerprint, &root(&st).await?, old)?;
            } else {
                sealed = Some(seal(&st, &key, &h, &t.fingerprint).await?);
            }
        }
        changes.push((t.host_id, ver, sealed));
    }
    if st.vault.epoch().await.as_ref() != Some(&was) {
        return Err(locked());
    }
    let sid = auth.session.token_hash;
    let k = key.clone();
    let ids=st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        if !tx.query_row("SELECT EXISTS(SELECT 1 FROM identities i JOIN sessions s ON s.token_hash=i.token JOIN users u ON u.username=i.username WHERE i.token=? AND i.username=? AND i.grant_epoch=? AND unixepoch(s.expires_at)>unixepoch() AND u.role='admin' AND u.disabled=0)",params![sid,owner,was],|r|r.get::<_,bool>(0))? {return Err(denied())}
        let mut ids=Vec::new();
        for (h,ver,sealed) in changes{
            if revision(&tx,&k,&h,&owner,result,enable)?.0!=ver{return Err(stale())}
            let epoch=format!("svc-{}",Uuid::new_v4());
            if result{
                match action.as_str(){
                    "grant"=>tx.execute("INSERT INTO client_result_grants(key_id,host_id,grant_id) VALUES(?,?,?)",params![k,h,epoch])?,
                    "revoke"=>tx.execute("DELETE FROM client_result_grants WHERE key_id=? AND host_id=?",params![k,h])?,
                    _=>tx.execute("UPDATE client_result_grants SET locked=?,updated=unixepoch() WHERE key_id=? AND host_id=?",params![action=="lock",k,h])?,
                };
            }else if collect{
                if let Some(s)=sealed{
                    tx.execute("INSERT INTO monitor_ssh_grants(owner,host_id,generation,epoch,binding,sealed) VALUES(?,?,?,?,?,?)
                        ON CONFLICT(host_id) DO UPDATE SET owner=excluded.owner,generation=excluded.generation,epoch=excluded.epoch,binding=excluded.binding,sealed=excluded.sealed,locked=0,updated=unixepoch()",
                        params![owner,h,s.generation,s.epoch,s.binding,s.sealed])?;
                }else if action=="revoke"{
                    tx.execute("DELETE FROM monitor_ssh_grants WHERE host_id=?",[&h])?;
                }else{
                    tx.execute("UPDATE monitor_ssh_grants SET locked=?,epoch=?,updated=unixepoch() WHERE host_id=?",params![action=="lock",epoch,h])?;
                }
            }else if let Some(s)=sealed {
                tx.execute("INSERT INTO client_ssh_grants(key_id,host_id,generation,epoch,binding,sealed) VALUES(?,?,?,?,?,?)
                    ON CONFLICT(key_id,host_id) DO UPDATE SET generation=excluded.generation,epoch=excluded.epoch,binding=excluded.binding,sealed=excluded.sealed,locked=0,updated=unixepoch()",
                    params![k,h,s.generation,s.epoch,s.binding,s.sealed])?;
            }else if action=="revoke"{
                tx.execute("DELETE FROM client_ssh_grants WHERE key_id=? AND host_id=?",params![k,h])?;
            }else{
                tx.execute("UPDATE client_ssh_grants SET locked=?,epoch=?,updated=unixepoch() WHERE key_id=? AND host_id=?",params![action=="lock",epoch,k,h])?;
            }
            let kind=if collect{"collection"}else if result{"result"}else{"ssh"};
            tx.execute("INSERT INTO audit_logs(timestamp,category,host_id,action,summary,status,details_json)
                VALUES(?,'client_api',?,?,?,'success',?)",params![chrono::Utc::now().to_rfc3339(),h,format!("{kind}.{action}"),format!("{owner} · {kind} · {action}"),json!({"key_id":k}).to_string()])?;
            ids.push(h)
        }
        tx.commit()?;
        Ok(ids)
    }).await?;
    if !result {
        st.unattended
            .remove(|id, host, _| id == key && ids.iter().any(|h| h == host))
            .await;
        if collect {
            for id in &ids {
                st.monitor.disconnect(id).await;
            }
        }
    }
    Ok(Json(json!({"ok":true,"updated":ids.len()})))
}

// The dedicated result key can never open the SSH envelope or a pending command.
// Both the task's original grant id and the live caller must match on every read.
pub(crate) async fn output_key(
    st: &AppState,
    k: &str,
    h: &str,
    id: &str,
    writing: bool,
) -> AppResult<Option<Secret>> {
    let (kid, host, task) = (k.to_owned(), h.to_owned(), id.to_owned());
    let link=st.db.with_conn(move|c|{
        Ok(c.query_row("SELECT g.grant_id,g.locked FROM client_output_links l JOIN client_result_grants g USING(grant_id)
            JOIN client_requests r ON r.id=l.task_id AND r.key_id=g.key_id AND r.host_id=g.host_id
            JOIN client_keys k ON k.id=g.key_id AND k.generation=r.generation JOIN users u ON u.username=k.owner
            WHERE l.task_id=? AND k.id=? AND g.host_id=? AND u.role='admin' AND u.disabled=0 AND k.revoked IS NULL AND k.expires>unixepoch()
              AND NOT EXISTS(SELECT 1 FROM client_access a WHERE a.key_id=k.id AND a.disabled=1)",
            params![task,kid,host],|r|Ok((r.get::<_,String>(0)?,r.get::<_,bool>(1)?))).optional()?)
    }).await?;
    match link {
        None => Ok(None),
        Some((_, true)) if !writing => Err(locked()),
        Some((grant, _)) => derive(
            &root(st).await?,
            &format!("result-only:{k}:{h}:{id}:{grant}"),
        )
        .map(Some),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn rejects_shared_paths_and_weak_service_material() {
        use std::{
            fs,
            os::unix::fs::{PermissionsExt, symlink},
        };
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        fs::create_dir(&data).unwrap();
        let file = root.path().join("service");
        let raw: [u8; 32] = std::array::from_fn(|i| i as u8);
        fs::write(&file, raw).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_secret(&file, &data).is_ok());
        assert!(read_secret(&file, root.path()).is_err());
        let link = root.path().join("link");
        symlink(&file, &link).unwrap();
        assert!(read_secret(&link, &data).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_secret(&file, &data).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&file, [0u8; 32]).unwrap();
        assert!(read_secret(&file, &data).is_err());
        fs::write(&file, [1u8; 31]).unwrap();
        assert!(read_secret(&file, &data).is_err());
    }
    #[test]
    fn service_grant_keys_bind_identity_and_purpose() {
        let external = Zeroizing::new(std::array::from_fn(|i| i as u8));
        let (ssh, request) = keys(&external, "binding1", "g1").unwrap();
        let (rotated, second) = keys(&external, "binding1", "g2").unwrap();
        let (other, foreign) = keys(&external, "binding2", "g1").unwrap();
        assert!(ssh != request && ssh != rotated && ssh != other);
        assert!(request == second && request != foreign);
    }
    #[tokio::test]
    async fn pools_are_scoped_by_client_host_and_epoch() {
        let p = Pools::default();
        let a = p.get("one", "h", "e").await.unwrap();
        assert!(Arc::ptr_eq(&a, &p.get("one", "h", "e").await.unwrap()));
        assert!(!Arc::ptr_eq(&a, &p.get("two", "h", "e").await.unwrap()));
        assert!(!Arc::ptr_eq(&a, &p.get("one", "j", "e").await.unwrap()));
        assert!(!Arc::ptr_eq(&a, &p.get("one", "h", "x").await.unwrap()));
        p.revoke("one").await;
        assert!(p.0.lock().await.keys().all(|(k, _)| k == "two"));
    }
}
