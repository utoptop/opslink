//! Local sign-in. Only the browser holds the random, short-lived wrapping key.
//! The sealed password needed to unlock the vault never reaches disk or JS.
//! The flow row holds only metadata so account resets/revocation also cancel it.
use super::*;
use crate::security::vault::VaultManager;
use axum_extra::extract::cookie::SameSite;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::Rng;
use std::collections::HashMap;
use tokio::sync::Mutex;

const COOKIE: &str = "opslink_password_mfa";
const TTL: i64 = 180;

struct Challenge {
    account: CheckedPassword,
    password: String,
    legacy: String,
}

#[derive(Default)]
pub(crate) struct LoginChallenges(Mutex<HashMap<String, Challenge>>);

fn cookie(st: &AppState, value: String, secs: i64) -> Cookie<'static> {
    Cookie::build((COOKIE, value))
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(
            st.config.secure_cookie
                || env("OPSLINK_PUBLIC_URL").is_some_and(|v| v.starts_with("https://")),
        )
        .path("/api/v1/auth")
        .max_age(time::Duration::seconds(secs))
        .build()
}

fn id(value: &str) -> String {
    hash_session_token(&format!("password-mfa:{value}"))
}

async fn session(st: &AppState, jar: &CookieJar) -> AppResult<Option<String>> {
    match jar.get(SESSION_COOKIE_NAME) {
        Some(c) => validate_session_token(&st.db, c.value()).await,
        None => Ok(None),
    }
}

pub(super) async fn start(
    State(st): State<AppState>,
    jar: CookieJar,
    Json(req): Json<Credentials>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let _permit = gate(&req).await?;
    let jar = discard(&st, jar).await?;
    let account = check_password(&st, &req).await?;
    let password = Zeroizing::new(req.password);
    let legacy = Zeroizing::new(req.master_password);
    if account.otp.is_none() {
        return complete_login(&st, jar, account, req.remember, None, password, legacy).await;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *key);
    let raw = URL_SAFE_NO_PAD.encode(&*key);
    let digest = id(&raw);
    let vault = VaultManager::service(key);
    let item = Challenge {
        account,
        password: vault.encrypt(b"login", &password).await?,
        legacy: vault.encrypt(b"legacy", &legacy).await?,
    };
    let jar = sso::discard(&st, jar).await?;
    let existing = session(&st, &jar).await?;
    let db_id = digest.clone();
    let name = item.account.name.clone();
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            tx.execute("DELETE FROM sso_flows WHERE expires<=unixepoch()", [])?;
            tx.execute(
                "INSERT INTO sso_flows(digest,provider,pending_user,session,remember,expires)
             VALUES(?,'local',?,?,?,unixepoch()+?)",
                params![db_id, name, existing, req.remember, TTL],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    let logins = st.logins.clone();
    logins.0.lock().await.insert(digest.clone(), item);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(TTL as u64)).await;
        logins.0.lock().await.remove(&digest);
    });
    let jar = jar.add(cookie(&st, raw, TTL));
    let status = current(&st, &jar).await?;
    Ok((jar, status))
}

pub(super) async fn has_pending(st: &AppState, jar: &CookieJar) -> AppResult<bool> {
    let Some(c) = jar.get(COOKIE) else {
        return Ok(false);
    };
    let digest = id(c.value());
    if !st.logins.0.lock().await.contains_key(&digest) {
        return Ok(false);
    }
    let existing = session(st, jar).await?;
    st.db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT EXISTS(SELECT 1 FROM sso_flows WHERE digest=? AND provider='local'
            AND session IS ? AND expires>unixepoch())",
                params![digest, existing],
                |r| r.get(0),
            )?)
        })
        .await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Code {
    otp: String,
}

pub(super) async fn verify_code(
    State(st): State<AppState>,
    jar: CookieJar,
    Json(req): Json<Code>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let _permit = rate_limit().await?;
    let value = jar.get(COOKIE).ok_or_else(denied)?.value();
    let digest = id(value);
    // Remove before checking the code to prevent parallel guesses or replay.
    let item = st
        .logins
        .0
        .lock()
        .await
        .remove(&digest)
        .ok_or_else(denied)?;
    let existing = session(&st, &jar).await?;
    let name = item.account.name.clone();
    let remember = st
        .db
        .with_conn(move |c| {
            c.query_row(
                "DELETE FROM sso_flows WHERE digest=? AND provider='local' AND pending_user=?
                AND session IS ? AND expires>unixepoch() RETURNING remember",
                params![digest, name, existing],
                |r| r.get::<_, bool>(0),
            )
            .optional()?
            .ok_or_else(denied)
        })
        .await?;
    if req.otp.len() != 6
        || !req.otp.bytes().all(|b| b.is_ascii_digit())
        || item.account.otp.is_none()
    {
        return Err(denied());
    }
    let step = login_factor(&st, &item.account, &req.otp).await?;
    let mut key = Zeroizing::new([0u8; 32]);
    if URL_SAFE_NO_PAD
        .decode_slice(value, &mut *key)
        .map_err(|_| denied())?
        != 32
    {
        return Err(denied());
    }
    let vault = VaultManager::service(key);
    let password = vault.decrypt(b"login", &item.password).await?;
    let legacy = vault.decrypt(b"legacy", &item.legacy).await?;
    complete_login(&st, jar, item.account, remember, step, password, legacy).await
}

pub(super) async fn discard(st: &AppState, jar: CookieJar) -> AppResult<CookieJar> {
    let Some(c) = jar.get(COOKIE) else {
        return Ok(jar);
    };
    let digest = id(c.value());
    st.logins.0.lock().await.remove(&digest);
    st.db
        .with_conn(move |c| {
            c.execute(
                "DELETE FROM sso_flows WHERE digest=? AND provider='local'",
                [digest],
            )?;
            Ok(())
        })
        .await?;
    Ok(jar.add(cookie(st, String::new(), 0)))
}

pub(super) async fn cancel(
    State(st): State<AppState>,
    jar: CookieJar,
    Json(_): Json<Value>,
) -> AppResult<(CookieJar, StatusCode)> {
    Ok((discard(&st, jar).await?, StatusCode::NO_CONTENT))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Config, db::Database};

    fn credentials() -> Json<Credentials> {
        Json(Credentials {
            username: "owner".into(),
            password: "password-for-isolated-test".into(),
            remember: true,
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn password_stage_does_not_create_sessions_renew_or_unlock() -> AppResult<()> {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::from_env();
        config.data_dir = dir.path().to_owned();
        config.vault_idle_timeout_secs = 120;
        let st = AppState::new(config, Database::open_in_memory()?);
        let _ = setup(State(st.clone()), CookieJar::new(), credentials()).await?;
        let seed = st
            .service_key()
            .await?
            .encrypt(b"otp:owner", "A".repeat(32).as_str())
            .await?;
        st.db
            .with_conn(move |c| {
                c.execute("UPDATE users SET otp=? WHERE username='owner'", [seed])?;
                c.execute("DELETE FROM sessions", [])?;
                Ok(())
            })
            .await?;
        // If login touched the shared vault, this would jump back to 119.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let before = st.vault.status().await.seconds_until_auto_lock.unwrap();
        let (jar, Json(status)) = start(State(st.clone()), CookieJar::new(), credentials()).await?;
        assert!(st.vault.status().await.seconds_until_auto_lock.unwrap() <= before);
        assert_eq!(status["authenticated"], false);
        assert_eq!(status["vault_unlocked"], false);
        assert_eq!(status["login_pending"], true);
        assert!(jar.get(SESSION_COOKIE_NAME).is_none());
        let _ = discard(&st, jar).await?;
        st.vault.lock().await;
        let (jar, _) = start(State(st.clone()), CookieJar::new(), credentials()).await?;
        assert!(!st.vault.is_unlocked().await);
        assert!(has_pending(&st, &jar).await?);
        assert!(!has_pending(&st, &CookieJar::new()).await?);
        st.db
            .with_conn(|c| {
                assert_eq!(
                    c.query_row("SELECT count(*) FROM sessions", [], |r| r.get::<_, u64>(0))?,
                    0
                );
                c.execute(
                    "UPDATE sso_flows SET expires=unixepoch()-1 WHERE provider='local'",
                    [],
                )?;
                Ok(())
            })
            .await?;
        assert!(!has_pending(&st, &jar).await?);
        assert!(
            verify_code(
                State(st.clone()),
                jar,
                Json(Code {
                    otp: "000000".into()
                })
            )
            .await
            .is_err()
        );
        let (jar, _) = start(State(st.clone()), CookieJar::new(), credentials()).await?;
        st.db
            .with_conn(|c| {
                c.execute("UPDATE users SET otp=NULL WHERE username='owner'", [])?;
                Ok(())
            })
            .await?;
        assert!(!has_pending(&st, &jar).await?);
        assert!(
            verify_code(
                State(st.clone()),
                jar,
                Json(Code {
                    otp: "000000".into()
                })
            )
            .await
            .is_err()
        );
        assert!(!st.vault.is_unlocked().await);
        Ok(())
    }
}
