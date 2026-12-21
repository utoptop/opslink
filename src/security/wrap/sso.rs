//! A separate envelope for each verified external identity. Neither an OAuth
//! client secret nor the monitoring/MFA service key may be used for unlocking.
use super::*;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

fn unavailable() -> AppError {
    AppError::Internal("SSO key unavailable. Restore sso.key or check auth.sso_key".into())
}

fn read_file(path: &Path) -> AppResult<Key> {
    let meta = fs::symlink_metadata(path).map_err(|_| unavailable())?;
    if !meta.is_file() || meta.len() != 32 {
        return Err(unavailable());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(unavailable());
        }
    }
    let mut key = Zeroizing::new([0u8; 32]);
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut *key))
        .map_err(|_| unavailable())?;
    Ok(key)
}

fn load_key(path: &Path, create: bool) -> AppResult<Key> {
    if create && !path.try_exists().map_err(|_| unavailable())? {
        let dir = path.parent().ok_or_else(unavailable)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|_| unavailable())?;
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *key);
        tmp.write_all(&*key)
            .and_then(|_| tmp.as_file().sync_all())
            .map_err(|_| unavailable())?;
        match tmp.persist_noclobber(path) {
            Ok(_) => {
                #[cfg(unix)]
                File::open(dir)
                    .and_then(|d| d.sync_all())
                    .map_err(|_| unavailable())?;
            }
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err(unavailable()),
        }
    }
    read_file(path)
}

// A missing key must never be replaced during authentication. Bootstrap the
// deployment key only during an authenticated enrollment, before any wraps exist.
async fn deployment(st: &AppState, for_enrollment: bool) -> AppResult<VaultManager> {
    let key = if let Some(v) = crate::security::identity::env("OPSLINK_SSO_KEY") {
        let v = Zeroizing::new(v);
        let mut bytes = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(v.as_bytes(), &mut *bytes).map_err(|_| unavailable())?;
        bytes
    } else {
        let path = st.config.data_dir.join("sso.key");
        let create = for_enrollment
            && st
                .db
                .with_conn(|c| {
                    Ok(c.query_row(
                        "SELECT NOT EXISTS(SELECT 1 FROM sso_links WHERE vault_wrap IS NOT NULL)",
                        [],
                        |r| r.get::<_, bool>(0),
                    )?)
                })
                .await?;
        tokio::task::spawn_blocking(move || load_key(&path, create))
            .await
            .map_err(|_| unavailable())??
    };
    if key.iter().all(|&b| b == 0) {
        return Err(unavailable());
    }
    Ok(VaultManager::service(key))
}

fn aad(user: &str, provider: &str, subject: &str) -> String {
    format!("opslink:sso:v1:{user}:{provider}:{subject}")
}

pub(crate) async fn seal(
    st: &AppState,
    user: &str,
    provider: &str,
    subject: &str,
) -> AppResult<String> {
    let key = st.vault.copy_key().await?;
    let plain = Zeroizing::new(B64.encode(&*key));
    deployment(st, true)
        .await?
        .encrypt(aad(user, provider, subject).as_bytes(), &plain)
        .await
}

// The caller still needs to commit a fresh authentication grant before
// activation. Do not expose an unlocked epoch on a race with revocation.
pub(crate) async fn unseal(
    st: &AppState,
    user: &str,
    provider: &str,
    subject: &str,
    wrapped: &str,
) -> AppResult<Key> {
    let content = deployment(st, false)
        .await?
        .decrypt(aad(user, provider, subject).as_bytes(), wrapped)
        .await
        .map_err(|_| unavailable())?;
    decode(&content)
}

// Skip the key file entirely when the account has no applicable links.
pub(crate) async fn envelopes(
    st: &AppState,
    old: &str,
    new: &str,
) -> AppResult<Vec<(String, String, String)>> {
    let rename = old != new;
    let owner = old.to_owned();
    let links=st.db.with_conn(move|c|{
        let mut q=c.prepare_cached("SELECT provider,subject FROM sso_links WHERE username=? AND (vault_wrap IS NULL OR ?)")?;
        Ok(q.query_map(params![owner,rename],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
    }).await?;
    let mut out = vec![];
    for (provider, subject) in links {
        let data = seal(st, new, &provider, &subject).await?;
        out.push((provider, subject, data));
    }
    Ok(out)
}

pub(crate) fn save(
    tx: &rusqlite::Transaction<'_>,
    username: &str,
    items: Vec<(String, String, String)>,
) -> AppResult<()> {
    for (p, s, wrapped) in items {
        tx.execute("UPDATE sso_links SET vault_wrap=? WHERE provider=? AND subject=? AND username=? AND vault_wrap IS NULL",
                   params![wrapped,p,s,username])?;
    }
    Ok(())
}

pub(crate) async fn provision(st: &AppState, token: &str) -> AppResult<()> {
    let who = crate::security::identity::lookup(st, token.to_owned()).await?;
    if !who.unlocked(st).await {
        return Ok(());
    }
    let items = envelopes(st, &who.username, &who.username).await?;
    if items.is_empty() {
        return Ok(());
    }
    let token = token.to_owned();
    let user = who.username;
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        let valid=tx.query_row("SELECT EXISTS(SELECT 1 FROM identities JOIN users USING(username) JOIN sessions ON token=token_hash
             WHERE token=? AND username=? AND disabled=0 AND role='admin' AND grant_epoch=? AND unixepoch(expires_at)>unixepoch())",
             params![token,user,who.grant],|r|r.get::<_,bool>(0))?;
        if !valid {return Err(denied())}
        save(&tx,&user,items)?;
        tx.commit()?;
        Ok(())
    }).await
}
