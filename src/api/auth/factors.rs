//! Self-service factors for the current local account only.
use super::*;
use crate::error::AppError;
use argon2::{
    Argon2,
    password_hash::{PasswordVerifier, phc::PasswordHash},
};
use serde::Deserialize;

pub(super) async fn methods(
    State(st): State<AppState>,
    auth: AuthSession,
) -> AppResult<Json<Value>> {
    let name = auth.identity.username;
    st.db
        .with_conn(move |c| {
            let otp: bool = c.query_row(
                "SELECT otp IS NOT NULL FROM users WHERE username=? AND disabled=0",
                [&name],
                |r| r.get(0),
            )?;
            let mut q =
                c.prepare("SELECT provider FROM sso_links WHERE username=? ORDER BY provider")?;
            let linked = q
                .query_map([name], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Json(
                json!({"totp":otp,"linked":linked,"providers":sso::availability()}),
            ))
        })
        .await
}

// A stolen login cookie alone cannot add another path into the account.
pub(crate) async fn recheck(
    st: &AppState,
    auth: &AuthSession,
    password: String,
    otp: &str,
) -> AppResult<()> {
    if auth.identity.role == "admin" && !auth.identity.unlocked(st).await {
        return Err(AppError::VaultLocked);
    }
    if password.is_empty() || password.len() > 256 || otp.len() > 6 {
        return Err(denied());
    }
    let _permit = rate_limit().await?;
    let name = auth.identity.username.clone();
    let who = name.clone();
    let (hash, seed) = st
        .db
        .with_conn(move |c| {
            c.query_row(
                "SELECT password,otp FROM users WHERE username=? AND disabled=0",
                [who],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()?
            .ok_or_else(denied)
        })
        .await?;
    let password = Zeroizing::new(password);
    let checked = tokio::task::spawn_blocking(move || {
        let parsed = PasswordHash::new(&hash).map_err(|_| denied())?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .map_err(|_| denied())?;
        Ok::<_, AppError>(hash)
    })
    .await
    .map_err(|_| denied())??;
    let step = if let Some(ref enc) = seed {
        let key = st
            .service_key()
            .await?
            .decrypt(format!("otp:{name}").as_bytes(), enc)
            .await?;
        Some(verify(&key, otp)?)
    } else {
        None
    };
    let token = auth.token_hash.clone();
    st.db
        .with_conn(move |c| {
            if c.execute(
                "UPDATE users SET last_step=coalesce(?1,last_step)
            WHERE username=?2 AND password=?3 AND otp IS ?4 AND disabled=0
            AND (?1 IS NULL OR last_step<?1)
            AND EXISTS(SELECT 1 FROM identities WHERE token=?5 AND username=?2)",
                params![step, name, checked, seed, token],
            )? != 1
            {
                return Err(denied());
            }
            Ok(())
        })
        .await
}

#[derive(Deserialize)]
pub(super) struct Change {
    action: String,
    password: String,
    #[serde(default)]
    otp: String,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    code: String,
}
pub(super) async fn change(
    State(st): State<AppState>,
    auth: AuthSession,
    jar: CookieJar,
    Json(body): Json<Change>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let name = auth.identity.username.clone();
    let action = body.action;
    let next = match action.as_str() {
        "totp.bind" => {
            if body.secret.len() != 32 || body.code.len() != 6 {
                return Err(denied());
            }
            let step = verify(&body.secret, &body.code)?;
            let encrypted = st
                .service_key()
                .await?
                .encrypt(format!("otp:{name}").as_bytes(), &body.secret)
                .await?;
            Some((encrypted, step))
        }
        "totp.unbind" if env("OPSLINK_REQUIRE_TOTP").as_deref() == Some("true") => {
            return Err(AppError::Conflict("部署策略要求启用双重验证".into()));
        }
        "totp.unbind" | "google.unbind" | "github.unbind" => None,
        _ => return Err(AppError::BadRequest("Invalid authentication method".into())),
    };
    recheck(&st, &auth, body.password, &body.otp).await?;
    let token = auth.token_hash;
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        if !tx.query_row("SELECT EXISTS(SELECT 1 FROM identities WHERE token=? AND username=?)",params![token,name],|r|r.get::<_,bool>(0))?{return Err(denied())}
        let n=if let Some((seed,step))=next {
            tx.execute("UPDATE users SET otp=?,last_step=? WHERE username=? AND disabled=0",params![seed,step,name])?
        }else if action=="totp.unbind" {
            tx.execute("UPDATE users SET otp=NULL,last_step=-1 WHERE username=? AND otp IS NOT NULL AND disabled=0",[&name])?
        }else{
            let provider=action.trim_end_matches(".unbind");
            tx.execute("DELETE FROM sso_links WHERE username=? AND provider=?",params![name,provider])?
        };
        if n!=1{return Err(AppError::Conflict("Authentication method not linked".into()))}
        tx.execute("DELETE FROM sso_flows WHERE pending_user=?",[&name])?;
        tx.execute("DELETE FROM sessions WHERE token_hash IN(SELECT token FROM identities WHERE username=?)",[&name])?;
        tx.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES(?1,?2,?2,'success',unixepoch())",params![format!("user.{action}"),name])?;
        tx.commit()?; Ok(())
    }).await?;
    if auth.identity.role == "admin" {
        seal(&st).await;
    }
    Ok((
        jar.add(build_clear_cookie(st.config.secure_cookie)),
        Json(json!({"login_required":true})),
    ))
}
