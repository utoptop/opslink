use crate::{
    error::{AppError, AppResult},
    security::{auth::UnlockedAuth, vault::VaultManager},
    state::AppState,
};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use axum::{Json, extract::State};
use chrono::Utc;
use ring::hmac;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub fn denied() -> AppError {
    AppError::Unauthorized("Invalid credentials or verification code".into())
}
pub fn env(key: &str) -> Option<String> {
    crate::config::value(key).ok().filter(|s| !s.is_empty())
}
pub async fn managed(st: &AppState) -> AppResult<bool> {
    st.db
        .with_conn(|c| Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |r| r.get(0))?))
        .await
}
#[derive(Debug, Clone)]
pub struct Identity {
    pub username: String,
    pub role: String,
    pub grant: Option<String>,
}
impl Identity {
    pub fn admin(&self) -> AppResult<()> {
        if self.role == "admin" {
            Ok(())
        } else {
            Err(AppError::Unauthorized("Administrator required".into()))
        }
    }
    pub async fn unlocked(&self, st: &AppState) -> bool {
        self.role == "admin"
            && st
                .vault
                .epoch()
                .await
                .is_some_and(|e| self.grant.as_ref() == Some(&e))
    }
}
pub async fn lookup(st: &AppState, hash: String) -> AppResult<Identity> {
    Ok(lookup_scoped(st, hash).await?.0)
}
pub(crate) async fn lookup_scoped(st: &AppState, hash: String) -> AppResult<(Identity, bool)> {
    st.db.with_conn(move |c|{
    c.prepare_cached("SELECT u.username,u.role,i.grant_epoch, w.username IS NOT NULL
        FROM identities i JOIN users u ON u.username=i.username JOIN sessions s ON s.token_hash=i.token
        LEFT JOIN ws_subaccounts w ON w.username=u.username
        WHERE i.token=?1 AND u.disabled=0 AND s.expires_at>?2")?.query_row(params![hash,Utc::now().to_rfc3339()],
          |r|Ok((Identity{username:r.get(0)?,role:r.get(1)?,grant:r.get(2)?},r.get(3)?))).optional()?.ok_or_else(denied)
 }).await
}

pub(crate) fn totp(key: &[u8], step: i64) -> String {
    let mac = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key),
        &step.to_be_bytes(),
    );
    let b = mac.as_ref();
    let i = (b[19] & 15) as usize;
    let n = u32::from_be_bytes(b[i..i + 4].try_into().unwrap()) & 0x7fffffff;
    format!("{:06}", n % 1_000_000)
}
pub(crate) fn verify(secret: &str, code: &str) -> AppResult<i64> {
    let raw = Zeroizing::new(
        data_encoding::BASE32_NOPAD
            .decode(secret.as_bytes())
            .map_err(|_| denied())?,
    );
    if raw.len() != 20 {
        return Err(denied());
    }
    let now = Utc::now().timestamp() / 30;
    (now - 1..=now + 1)
        .find(|s| bool::from(totp(&raw, *s).as_bytes().ct_eq(code.as_bytes())))
        .ok_or_else(denied)
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Credentials {
    pub remember: bool,
    pub recovery: String,
    pub master_password: String,
    pub username: String,
    pub password: String,
    pub secret: String,
    pub otp: String,
    pub challenge: String,
}
pub(crate) static CAPACITY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
pub async fn gate(req: &Credentials) -> AppResult<tokio::sync::SemaphorePermit<'static>> {
    if req.secret.len() > 64
        || req.recovery.len() > 64
        || req.username.len() > 48
        || req.password.len() > 256
        || req.master_password.len() > 16384
        || req.otp.len() > 6
        || req.challenge.len() > 2048
    {
        return Err(denied());
    }
    let permit = rate_limit().await?;
    verify_challenge(req).await?;
    Ok(permit)
}

pub(crate) async fn rate_limit() -> AppResult<tokio::sync::SemaphorePermit<'static>> {
    use std::sync::Mutex;
    static TRIES: Mutex<Vec<i64>> = Mutex::new(Vec::new());
    let permit = CAPACITY.acquire().await.map_err(|_| denied())?;
    {
        let now = Utc::now().timestamp();
        let mut v = TRIES.lock().map_err(|_| denied())?;
        v.retain(|t| *t > now - 60);
        if v.len() >= 40 {
            return Err(AppError::Unauthorized("Please retry in one minute".into()));
        }
        v.push(now);
    }
    Ok(permit)
}
async fn verify_challenge(req: &Credentials) -> AppResult<()> {
    if env("OPSLINK_TURNSTILE_SITE_KEY").is_some() || env("OPSLINK_TURNSTILE_SECRET").is_some() {
        let secret = env("OPSLINK_TURNSTILE_SECRET").ok_or_else(denied)?;
        if req.challenge.is_empty() || req.challenge.len() > 2048 {
            return Err(denied());
        }
        let http = crate::security::proxy::apply_to_builder(
            reqwest::Client::builder().timeout(Duration::from_secs(8)),
            crate::security::proxy::ProxyScope::SsoAuth,
        )
        .map_err(|_| denied())?
        .build()
        .map_err(|_| denied())?;
        let resp = http
            .post("https://challenges.cloudflare.com/turnstile/v0/siteverify")
            .json(&json!({"secret":secret,"response":req.challenge}))
            .send()
            .await
            .map_err(|_| denied())?
            .json::<Value>()
            .await
            .map_err(|_| denied())?;
        if resp["success"] != true
            || env("OPSLINK_TURNSTILE_HOST").is_some_and(|host| resp["hostname"] != host)
        {
            return Err(denied());
        }
    }
    Ok(())
}

pub(crate) struct CheckedPassword {
    pub name: String,
    pub hash: String,
    pub otp: Option<String>,
}

pub(crate) async fn record_login(st: &AppState, username: &str, success: bool) -> AppResult<()> {
    let name = username.trim().to_ascii_lowercase();
    st.db
        .with_conn(move |c| {
            // Unrecognized inputs are attacker-controlled. Only emit a stable local
            // identifier, never the submitted login, factors, headers or body.
            let actor = c
                .query_row("SELECT id FROM iam_users WHERE username=?", [&name], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?;
            let details = json!({"actor_id":actor,"trace_id":uuid::Uuid::new_v4().to_string()});
            c.execute(
                "INSERT INTO audit_logs(timestamp,category,action,summary,status,details_json)
            VALUES(?,'security','auth.login','Password sign-in',?,?)",
                params![
                    Utc::now().to_rfc3339(),
                    if success { "success" } else { "denied" },
                    details.to_string()
                ],
            )?;
            Ok(())
        })
        .await
}

pub(crate) async fn check_password(st: &AppState, req: &Credentials) -> AppResult<CheckedPassword> {
    let result = verify_password(st, req).await;
    if result.is_err() {
        record_login(st, &req.username, false).await?;
    }
    result
}

async fn verify_password(st: &AppState, req: &Credentials) -> AppResult<CheckedPassword> {
    if req.password.is_empty() || req.username.trim().is_empty() {
        return Err(denied());
    }
    let name = req.username.trim().to_ascii_lowercase();
    let n = name.clone();
    let account = st
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT password,otp FROM users WHERE username=? AND disabled=0",
                [n],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()?)
        })
        .await?;
    let password = Zeroizing::new(req.password.clone());
    tokio::task::spawn_blocking(move || {
        let Some((hash, otp)) = account else {
            // Spend the same Argon2 work for unknown and disabled accounts.
            let _ = VaultManager::argon2_instance()?.hash_password(password.as_bytes());
            return Err(denied());
        };
        let parsed = PasswordHash::new(&hash).map_err(|_| denied())?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .map_err(|_| denied())?;
        if otp.is_none() && env("OPSLINK_REQUIRE_TOTP").as_deref() == Some("true") {
            return Err(denied());
        }
        Ok(CheckedPassword { name, hash, otp })
    })
    .await
    .map_err(|_| denied())?
}

pub async fn authenticate(st: &AppState, req: Credentials, token: String) -> AppResult<()> {
    let checked = check_password(st, &req).await?;
    let step = login_factor(st, &checked, &req.otp).await?;
    identify(st, checked, step, token).await
}

pub(crate) async fn login_factor(
    st: &AppState,
    account: &CheckedPassword,
    code: &str,
) -> AppResult<Option<i64>> {
    let CheckedPassword { name, otp, .. } = account;
    let mut step = None;
    if let Some(enc) = otp {
        let secret = st
            .service_key()
            .await?
            .decrypt(format!("otp:{name}").as_bytes(), enc)
            .await?;
        match verify(&secret, code) {
            Ok(value) => step = Some(value),
            Err(error) => {
                record_login(st, name, false).await?;
                return Err(error);
            }
        }
    } else if env("OPSLINK_REQUIRE_TOTP").as_deref() == Some("true") {
        return Err(denied());
    }
    Ok(step)
}

pub(crate) async fn identify(
    st: &AppState,
    account: CheckedPassword,
    step: Option<i64>,
    token: String,
) -> AppResult<()> {
    let CheckedPassword {
        name,
        hash: checked,
        otp,
    } = account;
    if otp.is_some() != step.is_some() {
        return Err(denied());
    }
    st.db.with_conn(move|c|{
    let tx=c.unchecked_transaction()?;
    let changed=tx.execute("UPDATE users SET last_step=coalesce(?1,last_step) WHERE username=?2 AND password=?3 AND otp IS ?4 AND disabled=0 AND (?1 IS NULL OR last_step<?1)",params![step,name,checked,otp])?;
    if changed!=1{return Err(denied())}
    tx.execute("INSERT INTO identities(token,username) VALUES(?,?)",params![token,name])?;
    tx.commit()?;Ok(())
 }).await
}

pub async fn users(State(st): State<AppState>, _: UnlockedAuth) -> AppResult<Json<Value>> {
    st.db.with_conn(|c|{
    let mut q=c.prepare("SELECT username,role,otp IS NOT NULL,disabled,created_at,EXISTS(SELECT 1 FROM ws_subaccounts s WHERE s.username=users.username) FROM users ORDER BY username")?;
    let rows=q.query_map([],|r|Ok(json!({"username":r.get::<_,String>(0)?,"role":r.get::<_,String>(1)?,"mfa":r.get::<_,bool>(2)?,"disabled":r.get::<_,bool>(3)?,"created_at":r.get::<_,String>(4)?,"workspace_only":r.get::<_,bool>(5)?})))?.collect::<Result<Vec<_>,_>>()?;
    Ok(Json(json!(rows)))
 }).await
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Account {
    workspace_only: bool,
    username: String,
    role: String,
    password: String,
    secret: String,
    code: String,
    action: String,
}
pub async fn manage(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(a): Json<Account>,
) -> AppResult<Json<Value>> {
    let name = a.username.trim().to_ascii_lowercase();
    if !(3..=48).contains(&name.len())
        || !name
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x))
    {
        return Err(AppError::BadRequest("Invalid username".into()));
    }
    let actor = auth.session.identity.username;
    let first = !managed(&st).await?;
    if first || (a.action == "create" && a.role == "admin") {
        return Err(AppError::Conflict("An administrator already exists".into()));
    }

    if actor == name {
        return Err(AppError::BadRequest(
            "Cannot change your own account here".into(),
        ));
    }
    let password = if matches!(a.action.as_str(), "create" | "reset") {
        if !(12..=256).contains(&a.password.len()) {
            return Err(AppError::BadRequest(
                "Use a password of 12–256 bytes".into(),
            ));
        }
        let pw = Zeroizing::new(a.password);
        Some(
            tokio::task::spawn_blocking(move || {
                VaultManager::argon2_instance()?
                    .hash_password(pw.as_bytes())
                    .map(|p| p.to_string())
                    .map_err(|_| denied())
            })
            .await
            .map_err(|_| denied())??,
        )
    } else {
        None
    };
    let otp = if !a.secret.is_empty() {
        verify(&a.secret, &a.code)?;
        Some(
            st.service_key()
                .await?
                .encrypt(format!("otp:{name}").as_bytes(), &a.secret)
                .await?,
        )
    } else {
        None
    };
    if (a.action == "mfa"
        || (env("OPSLINK_REQUIRE_TOTP").as_deref() == Some("true") && a.action == "create"))
        && otp.is_none()
    {
        return Err(AppError::BadRequest("Authenticator required".into()));
    }
    st.db.with_conn(move|c|{
    let tx=c.unchecked_transaction()?;
    if !tx.prepare_cached("SELECT 1 FROM identities i JOIN sessions s ON i.token=s.token_hash JOIN users u USING(username)
        WHERE u.username=? AND i.token=? AND u.role='admin' AND u.disabled=0 AND unixepoch(s.expires_at)>unixepoch()")?
        .exists(params![actor,auth.session.token_hash])?{return Err(denied())}
    if matches!(a.action.as_str(),"disable"|"delete") && tx.prepare_cached(
        "SELECT 1 FROM iam_users u JOIN iam_members m ON m.user_id=u.id WHERE u.username=? AND m.role='owner'")?.exists([&name])?{
        return Err(AppError::Conflict("Transfer organization ownership before disabling or deleting this account".into()))
    }
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE username=? AND role='admin')",[&name],|r|r.get::<_,bool>(0))?{return Err(denied())}
    if matches!(a.action.as_str(),"disable"|"delete"){
        crate::api::workspaces::revoke_held(&tx,None,&name,&actor)?;
        crate::api::workspaces::iam::deactivate(&tx,&name,&actor)?;
    }
    let changed=match a.action.as_str(){
     "create" if matches!(a.role.as_str(),"viewer"|"approver")=>tx.execute("INSERT OR IGNORE INTO users(username,role,password,otp) VALUES(?,?,?,?)",params![name,a.role,password,otp])?,
     "disable"|"enable"=>tx.execute("UPDATE users SET disabled=? WHERE username=?",params![a.action=="disable",name])?,
     "reset"=>tx.execute("UPDATE users SET password=? WHERE username=?",params![password,name])?,
     "mfa"=>tx.execute("UPDATE users SET otp=?,last_step=-1 WHERE username=?",params![otp,name])?,
     "delete"=>tx.execute("DELETE FROM users WHERE username=?",[&name])?,
     "revoke"=>1,
     _=>return Err(AppError::BadRequest("Invalid account action".into()))
    };
    if changed==0{return Err(AppError::Conflict("Username unavailable".into()))}
    if a.action=="create" && a.workspace_only {
        if a.role!="viewer"{return Err(AppError::BadRequest("Workspace subaccounts use the viewer identity".into()))}
        tx.execute("INSERT INTO ws_subaccounts VALUES(?)",[&name])?;
    }
    if matches!(a.action.as_str(),"reset"|"mfa") {
        tx.execute("DELETE FROM sso_links WHERE username=?",[&name])?;
    }
    tx.execute("DELETE FROM sso_flows WHERE pending_user=?",[&name])?;
    if !tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE role='admin' AND disabled=0)",[],|r|r.get::<_,bool>(0))?{
        return Err(AppError::Conflict("Keep at least one enabled administrator".into()))
    }
    tx.execute("DELETE FROM sessions WHERE token_hash IN(SELECT token FROM identities WHERE username=?)",[&name])?;
    tx.execute("INSERT INTO jobs(kind,target,actor,finished,status) VALUES(?,?,?,unixepoch(),'success')",params![format!("user.{}",a.action),name,actor])?;
    tx.commit()?;Ok(())
 }).await?;
    Ok(Json(json!({"login_required":false})))
}

#[cfg(test)]
mod tests {
    #[test]
    fn rfc6238_suffix() {
        assert_eq!(super::totp(b"12345678901234567890", 1), "287082");
    }
}

fn username(raw: &str) -> AppResult<String> {
    let id = raw.trim().to_ascii_lowercase();
    if !(3..=48).contains(&id.len())
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(AppError::BadRequest(
            "ID must be 3–48 letters, digits, dots, dashes or underscores".into(),
        ));
    }
    Ok(id)
}
async fn hash_password(value: String) -> AppResult<String> {
    if !(12..=256).contains(&value.len()) {
        return Err(AppError::BadRequest(
            "Use a login password of 12–256 bytes".into(),
        ));
    }
    let value = Zeroizing::new(value);
    tokio::task::spawn_blocking(move || {
        VaultManager::argon2_instance()?
            .hash_password(value.as_bytes())
            .map(|p| p.to_string())
            .map_err(|_| denied())
    })
    .await
    .map_err(|_| denied())?
}
pub async fn prepare_owner(
    st: &AppState,
    req: &Credentials,
) -> AppResult<(String, String, Option<String>)> {
    let name = username(&req.username)?;
    let hash = hash_password(req.password.clone()).await?;
    let otp = if !req.secret.is_empty() {
        verify(&req.secret, &req.otp)?;
        Some(
            st.service_key()
                .await?
                .encrypt(format!("otp:{name}").as_bytes(), &req.secret)
                .await?,
        )
    } else if env("OPSLINK_REQUIRE_TOTP").as_deref() == Some("true") {
        return Err(AppError::BadRequest("Authenticator required".into()));
    } else {
        None
    };
    Ok((name, hash, otp))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Profile {
    username: String,
    current_password: String,
    current_otp: String,
    password: String,
    secret: String,
    code: String,
}
pub async fn profile(
    State(st): State<AppState>,
    auth: UnlockedAuth,
    Json(req): Json<Profile>,
) -> AppResult<Json<Value>> {
    let _permit = CAPACITY.acquire().await.map_err(|_| denied())?;
    let old = auth.session.identity.username;
    let new = username(&req.username)?;
    let name = old.clone();
    let (hash, enc) = st
        .db
        .with_conn(move |c| {
            Ok(c.query_row(
                "SELECT password,otp FROM users WHERE username=? AND disabled=0 AND role='admin'",
                [name],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )?)
        })
        .await?;
    let password = Zeroizing::new(req.current_password);
    let hash = tokio::task::spawn_blocking(move || {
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
    let mut next_otp = None;
    if let Some(encoded) = &enc {
        let v = st.service_key().await?;
        let raw = v.decrypt(format!("otp:{old}").as_bytes(), encoded).await?;
        step = Some(verify(&raw, &req.current_otp)?);
        next_otp = Some(v.encrypt(format!("otp:{new}").as_bytes(), &raw).await?);
    }
    if !req.secret.is_empty() {
        verify(&req.secret, &req.code)?;
        next_otp = Some(
            st.service_key()
                .await?
                .encrypt(format!("otp:{new}").as_bytes(), &req.secret)
                .await?,
        );
    }
    let (next_hash, envelope) = if req.password.is_empty() {
        (hash.clone(), None)
    } else {
        let wrapped = super::wrap::account(&st, &req.password).await?;
        (hash_password(req.password).await?, Some(wrapped))
    };
    let linked = if new != old {
        super::wrap::sso::envelopes(&st, &old, &new).await?
    } else {
        vec![]
    };
    st.db.with_conn(move|c|{
    let tx=c.unchecked_transaction()?;
    if new!=old&&tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE username=?)",[&new],|r|r.get::<_,bool>(0))?{return Err(AppError::Conflict("ID unavailable".into()))}
    if !tx.query_row("SELECT EXISTS(SELECT 1 FROM identities WHERE token=? AND username=?)",params![auth.session.token_hash,old],|r|r.get::<_,bool>(0))?{return Err(denied())}
    tx.execute("DELETE FROM sessions WHERE token_hash IN(SELECT token FROM identities WHERE username=?)",[&old])?;
    if tx.execute("UPDATE users SET vault_wrap=coalesce(?8,vault_wrap),username=?1,password=?2,otp=?3,last_step=coalesce(?4,-1) WHERE username=?5 AND password=?6 AND otp IS ?7 AND (?4 IS NULL OR last_step<?4)",params![new,next_hash,next_otp,step,old,hash,enc,envelope])?!=1{return Err(denied())}
    if new!=old {
        tx.execute("UPDATE sso_links SET vault_wrap=NULL WHERE username=?",[&new])?;
        super::wrap::sso::save(&tx,&new,linked)?;
    }
    tx.execute("INSERT INTO jobs(kind,target,actor,status,finished) VALUES('user.profile',?,?,'success',unixepoch())",params![new,old])?;
    tx.commit()?;Ok(())
 }).await?;
    st.vault.lock().await;
    st.diag_sessions.close_all().await;
    st.collab_terminals.clear_all().await;
    st.ssh_pool.disconnect_all().await;
    st.ss_tunnels.shutdown_all().await;
    Ok(Json(json!({"login_required":true})))
}
